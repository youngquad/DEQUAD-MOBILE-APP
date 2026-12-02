import { randomBytes as nodeRandom } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig, type Config } from '../src/config';
import { openStore } from '../src/db';
import {
  authorityPublicKey,
  createEnrolmentApp,
  loadEnrolmentConfig,
  newCode,
  openCodeStore,
} from '../src/enrolment';
import { openModelStore } from '../src/modelStore';
import { openSecAgg } from '../src/secagg';
import { clientUpdate } from '../../src/core/federated';
import { gaussian, mulberry32 } from '../../src/core/privacy';
import { DEFAULT_MODEL, MODEL_DIM } from '../../src/core/risk';
import {
  issueCertificate,
  signingKeyPair,
  verifyCertificate,
  type DeviceIdentity,
} from '../../src/core/secagg/identity';
import { advertise } from '../../src/core/secagg/protocol';
import { newSession, step } from '../../src/core/secagg/session';

const rb = (n: number) => new Uint8Array(nodeRandom(n));
const AUTHORITY_SECRET = nodeRandom(32).toString('hex');
const AUTHORITY_PK = authorityPublicKey(AUTHORITY_SECRET);
const NOW = Date.UTC(2026, 11, 2, 12);

async function json(res: Response) {
  const t = await res.text();
  try {
    return JSON.parse(t);
  } catch {
    return t;
  }
}

function enrolmentService(dbPath = ':memory:') {
  const config = { ...loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: AUTHORITY_SECRET }), dbPath, rateLimitPerMinute: 1e6 };
  const codes = openCodeStore(dbPath);
  const app = createEnrolmentApp({ config, codes, now: () => new Date(NOW), clientKey: () => 'c' });
  const enrol = (body: unknown) =>
    app.request('/v1/enrol', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { app, codes, enrol };
}

/** Enrol a new phone through the authority's HTTP API, as the app does. */
async function enrolPhone(svc: ReturnType<typeof enrolmentService>): Promise<DeviceIdentity> {
  const code = newCode();
  svc.codes.add([code]);
  const k = signingKeyPair(rb);
  const res = await svc.enrol({ code, devicePk: k.publicKey });
  expect(res.status).toBe(201);
  return { secretKey: k.secretKey, cert: (await json(res)).cert };
}

describe('enrolment authority', () => {
  it('issues one certificate per code, valid for the term, and never stores the device key', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'enrol-test-'));
    const svc = enrolmentService(join(dir, 'enrol.db'));
    const code = newCode();
    svc.codes.add([code]);
    const k = signingKeyPair(rb);
    const res = await svc.enrol({ code: code.toLowerCase(), devicePk: k.publicKey });
    expect(res.status).toBe(201);
    const { cert } = await json(res);
    expect(verifyCertificate(cert, AUTHORITY_PK, new Date(NOW))).toBe(true);
    expect(cert.notAfter).toBe('2027-04-01'); // 120 days

    expect((await svc.enrol({ code, devicePk: signingKeyPair(rb).publicKey })).status).toBe(403); // used
    expect((await svc.enrol({ code: newCode(), devicePk: k.publicKey })).status).toBe(403); // unknown
    expect((await svc.enrol({ code, devicePk: k.publicKey, studentId: 'x' })).status).toBe(422);

    const db = new DatabaseSync(join(dir, 'enrol.db'));
    const dump = JSON.stringify(db.prepare('SELECT * FROM enrolment_codes').all());
    expect(dump).not.toContain(k.publicKey);
    expect(dump).not.toContain(code);
  });

  it('refuses to share configuration with the aggregation server, and vice versa', () => {
    expect(() => loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: AUTHORITY_SECRET, INGEST_KEYS: 'x' })).toThrow(/must not share/);
    expect(() => loadConfig({ INGEST_KEYS: 'i', STAFF_KEYS: 's', AUTHORITY_SECRET_KEY: AUTHORITY_SECRET })).toThrow(/separately/);
  });
});

function aggregationServer(over: Partial<Config> = {}) {
  let clock = NOW;
  const now = () => new Date(clock);
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: 'ingest', STAFF_KEYS: 'staff', FL_MODE: 'secure', SECAGG_AUTHORITY_KEY: AUTHORITY_PK }),
    rateLimitPerMinute: 1e6,
    roundSize: 12,
    secaggMinClients: 5,
    ...over,
  };
  const models = openModelStore(':memory:');
  const secagg = openSecAgg(':memory:', { config, models, now });
  const app = createApp({ config, store: openStore(':memory:'), models, secagg, now, clientKey: () => 'c' });
  const call = async (method: 'GET' | 'POST', path: string, body?: unknown, token?: string) => {
    const res = await app.request(path, {
      method,
      headers: { authorization: 'Bearer ingest', 'content-type': 'application/json', ...(token ? { 'x-round-token': token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: await json(res) };
  };
  return { app, models, secagg, call, tick: (s: number) => (clock += s * 1000) };
}

describe('signed rounds over HTTP', () => {
  it('twelve enrolled phones complete a signed round; one drops out after sharing keys', async () => {
    const svc = enrolmentService();
    const srv = aggregationServer();
    const http = { get: (p: string, t?: string) => srv.call('GET', p, undefined, t), post: (p: string, b: unknown, t?: string) => srv.call('POST', p, b, t) };
    const policy = { minClients: 3, authorityPk: AUTHORITY_PK, now: new Date(NOW) };
    const rng = mulberry32(7);
    const phones = await Promise.all(
      Array.from({ length: 12 }, async (_, i) => {
        const examples = Array.from({ length: 8 }, () => ({
          x: [1, ...Array.from({ length: MODEL_DIM - 2 }, () => Math.abs(gaussian(rng))), 1],
          y: (rng() < 0.3 ? 1 : 0) as 0 | 1,
        }));
        return { id: await enrolPhone(svc), update: clientUpdate(DEFAULT_MODEL, examples, rng)!, session: newSession(`p${i}`), done: false, offline: false };
      }),
    );
    expect((await srv.call('GET', '/v1/secagg/round')).body.round.signed).toBe(true);

    const statuses = new Set<string>();
    for (let iter = 0; iter < 60 && phones.some((p) => !p.done && !p.offline); iter++) {
      for (const p of phones) {
        if (p.done || p.offline) continue;
        const r = await step(http, p.session, p.update, rb, policy, p.id);
        statuses.add(r.status);
        if (r.kind === 'continue') {
          p.session = r.session;
          if (p === phones[3] && r.session.client?.phase === 'shared' && !r.session.outgoing) p.offline = true;
        } else {
          expect(r.kind, r.status).toBe('done');
          p.done = true;
        }
      }
      const live = phones.filter((p) => !p.done && !p.offline);
      if (live.length && live.every((p) => p.session.client?.phase === 'masked' && !p.session.outgoing)) srv.tick(301);
    }
    expect(statuses).toContain('Confirming who is still in the round');
    expect(phones.filter((p) => p.done)).toHaveLength(11);
    const cand = srv.models.candidate()!;
    expect(cand.clients).toBe(11);
    const used = phones.filter((p) => p.done).map((p) => p.update.delta);
    cand.weights.forEach((w, j) =>
      expect(w).toBeCloseTo(DEFAULT_MODEL.weights[j] - 0.5 * (used.reduce((s, d) => s + d[j], 0) / used.length), 4),
    );
    expect(srv.secagg.status()).toMatchObject({ signed: true, recent: [expect.objectContaining({ outcome: 'done', helpedUnmask: 11 })] });
  });

  it('turns away adverts without a valid certificate or signature, and the same device twice', async () => {
    const svc = enrolmentService();
    const srv = aggregationServer();
    const round = (await srv.call('GET', '/v1/secagg/round')).body.round;
    const path = `/v1/secagg/rounds/${round.id}/advertise`;
    const id = await enrolPhone(svc);

    expect((await srv.call('POST', path, advertise(round.id, 7, rb).message)).status).toBe(422); // unsigned
    const rogue = signingKeyPair(rb);
    const k = signingKeyPair(rb);
    const forged = { secretKey: k.secretKey, cert: issueCertificate(rogue.secretKey, k.publicKey, '2027-01-31') };
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, forged).message)).status).toBe(422);
    const wrongRound = advertise('other-round', 7, rb, id).message;
    expect((await srv.call('POST', path, wrongRound)).status).toBe(422);
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, id).message)).status).toBe(201);
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, id).message)).status).toBe(409);
  });

  it('a phone built for signed rounds will not join an unsigned server (no downgrade)', async () => {
    const svc = enrolmentService();
    const id = await enrolPhone(svc);
    const srv = aggregationServer({ secaggAuthorityKey: null });
    const http = { get: (p: string, t?: string) => srv.call('GET', p, undefined, t), post: (p: string, b: unknown, t?: string) => srv.call('POST', p, b, t) };
    const update = clientUpdate(DEFAULT_MODEL, [{ x: [1, 1, 1, 1, 1, 1, 1], y: 1 }], mulberry32(1))!;
    const r = await step(http, newSession('x'), update, rb, { minClients: 3, authorityPk: AUTHORITY_PK }, id);
    expect(r).toMatchObject({ kind: 'continue', status: 'Waiting for a signed round' });
    expect(srv.secagg.status().current).toMatchObject({ joined: 0 });
  });
});
