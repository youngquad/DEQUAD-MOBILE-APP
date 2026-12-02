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
import { newSession, step, type CredentialWallet } from '../../src/core/secagg/session';
import {
  blindRequest,
  blindSign,
  epochKeyStatement,
  finishCredential,
  signTokenRequest,
  TOKEN_SLOTS,
  type RoundCredential,
} from '../../src/core/secagg/tokens';
import { emptyWallet, refill, take, type Wallet } from '../../src/core/secagg/wallet';
import { witnessOnce, witnessPublicKey, type WitnessState } from '../src/witness';

const rb = (n: number) => new Uint8Array(nodeRandom(n));
const AUTHORITY_SECRET = nodeRandom(32).toString('hex');
const AUTHORITY_PK = authorityPublicKey(AUTHORITY_SECRET);
const NOW = Date.UTC(2026, 11, 2, 12);
const authorityPkOf = (secret: string) => authorityPublicKey(secret);

async function json(res: Response) {
  const t = await res.text();
  try {
    return JSON.parse(t);
  } catch {
    return t;
  }
}

function enrolmentService(dbPath = ':memory:') {
  let clock = NOW;
  const config = { ...loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: AUTHORITY_SECRET }), dbPath, rateLimitPerMinute: 1e6 };
  const codes = openCodeStore(dbPath);
  const app = createEnrolmentApp({ config, codes, now: () => new Date(clock), clientKey: () => 'c' });
  const post = (path: string, body: unknown) =>
    app.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const enrol = (body: unknown) => post('/v1/enrol', body);
  const http = { post: async (path: string, body: unknown) => { const r = await post(path, body); return { status: r.status, body: await json(r) }; } };
  return { app, codes, enrol, http, setNow: (t: number) => (clock = t) };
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
  /** A fetch that reaches this app, for witnesses. */
  const fetchApp = ((url: string, init?: RequestInit) => app.request(new URL(url).pathname + new URL(url).search, init)) as typeof fetch;
  return { app, models, secagg, call, fetchApp, tick: (s: number) => (clock += s * 1000) };
}

/** A phone's wallet, filled from the authority over HTTP exactly as the app does. */
async function walletFor(svc: ReturnType<typeof enrolmentService>, identity: DeviceIdentity, at = NOW) {
  svc.setNow(at);
  // Today's slots only, to keep the tests quick (a real phone holds a week's worth).
  const r = await refill(emptyWallet(), { post: svc.http.post, identity, authorityPk: AUTHORITY_PK, randomBytes: rb, now: new Date(at), days: 0 });
  expect(r.error).toBeUndefined();
  let w: Wallet = r.wallet;
  const shown: RoundCredential[] = [];
  const wallet: CredentialWallet = {
    take(epoch, slot) {
      const t = take(w, epoch, slot);
      w = t.wallet;
      if (t.credential) shown.push(t.credential);
      return t.credential;
    },
  };
  return { wallet, shown, held: () => w };
}

describe('anonymous credentials from the authority', () => {
  it('issues one credential per day and slot for the week ahead, and never the same slot twice', async () => {
    const svc = enrolmentService();
    const id = await enrolPhone(svc);
    const first = await refill(emptyWallet(), { post: svc.http.post, identity: id, authorityPk: AUTHORITY_PK, randomBytes: rb, now: new Date(NOW) });
    expect(first.error).toBeUndefined();
    expect(first.added).toBe(8 * TOKEN_SLOTS); // today + 7 days
    // A fresh wallet (app reinstalled, or a phone trying for extra seats) gets nothing for slots already served.
    const again = await refill(emptyWallet(), { post: svc.http.post, identity: id, authorityPk: AUTHORITY_PK, randomBytes: rb, now: new Date(NOW) });
    expect(again.added).toBe(0);
    // A refill a day later only adds the newly reachable day.
    svc.setNow(NOW + 86_400_000);
    const later = await refill(first.wallet, { post: svc.http.post, identity: id, authorityPk: AUTHORITY_PK, randomBytes: rb, now: new Date(NOW + 86_400_000) });
    expect(later.added).toBe(TOKEN_SLOTS);
  });

  it('requires a valid certificate, a fresh signature, and in-range slots', async () => {
    const svc = enrolmentService();
    const id = await enrolPhone(svc);
    const req = [blindRequest('2026-12-02', 0, rb).request];
    expect((await svc.http.post('/v1/tokens', signTokenRequest(id, req, new Date(NOW)))).status).toBe(200);
    const stale = signTokenRequest(id, [blindRequest('2026-12-02', 1, rb).request], new Date(NOW - 10 * 60_000));
    expect((await svc.http.post('/v1/tokens', stale)).status).toBe(403);
    const k = signingKeyPair(rb);
    const forged = { secretKey: k.secretKey, cert: issueCertificate(signingKeyPair(rb).secretKey, k.publicKey, '2027-01-31') };
    expect((await svc.http.post('/v1/tokens', signTokenRequest(forged, [blindRequest('2026-12-02', 1, rb).request], new Date(NOW)))).status).toBe(403);
    const tampered = signTokenRequest(id, [blindRequest('2026-12-02', 1, rb).request], new Date(NOW));
    tampered.requests[0].slot = 2;
    expect((await svc.http.post('/v1/tokens', tampered)).status).toBe(403);
    for (const bad of [
      blindRequest('2026-12-01', 0, rb).request, // yesterday
      blindRequest('2026-12-20', 0, rb).request, // too far ahead
      blindRequest('2026-12-02', TOKEN_SLOTS, rb).request,
    ])
      expect((await svc.http.post('/v1/tokens', signTokenRequest(id, [bad], new Date(NOW)))).status).toBe(422);
  });

  it('keeps no record that could link a credential to the phone it was issued to', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'enrol-test-'));
    const svc = enrolmentService(join(dir, 'enrol.db'));
    const id = await enrolPhone(svc);
    const pending = blindRequest('2026-12-02', 3, rb);
    const res = await svc.http.post('/v1/tokens', signTokenRequest(id, [pending.request], new Date(NOW)));
    const cred = finishCredential(pending, res.body.tokens[0].blindSig, res.body.epochKeys[0], AUTHORITY_PK);
    const db = new DatabaseSync(join(dir, 'enrol.db'));
    const dump = JSON.stringify(db.prepare('SELECT * FROM issued').all()) + JSON.stringify(db.prepare('SELECT * FROM enrolment_codes').all());
    expect(dump).toContain('2026-12-02');
    for (const v of [id.cert.devicePk, pending.request.blinded, res.body.tokens[0].blindSig, cred.token.ekPk, cred.token.sig])
      expect(dump).not.toContain(v);
  });
});

describe('signed rounds with a transparency log', () => {
  it('phones wait until the round’s slot key is in a witnessed checkpoint, and every slot appears once', async () => {
    const LOG = nodeRandom(32).toString('hex');
    const W = nodeRandom(32).toString('hex');
    const svc = enrolmentService();
    const srv = aggregationServer({ logKey: LOG, logWitnessKeys: [witnessPublicKey(W)] });
    const logPk = witnessPublicKey(LOG);
    const witness = { logUrl: 'http://log.test', logPk, secretKey: W, fetch: srv.fetchApp };
    let wstate = (await witnessOnce(witness, null)) as { ok: true; state: WitnessState };
    expect(wstate.ok).toBe(true);
    const http = { get: (p: string, t?: string) => srv.call('GET', p, undefined, t), post: (p: string, b: unknown, t?: string) => srv.call('POST', p, b, t) };
    const policy = { minClients: 3, authorityPk: AUTHORITY_PK, now: new Date(NOW), logTrust: { logPk, witnesses: [witnessPublicKey(W)], threshold: 1 } };
    const update = clientUpdate(DEFAULT_MODEL, [{ x: [1, 1, 1, 1, 1, 1, 1], y: 1 }], mulberry32(3))!;
    const phones = await Promise.all(Array.from({ length: 5 }, async (_, i) => ({ creds: await walletFor(svc, await enrolPhone(svc)), session: newSession(`p${i}`) })));
    const stepAll = async () => {
      const out = [];
      for (const p of phones) {
        const r = await step(http, p.session, update, rb, policy, p.creds.wallet);
        if (r.kind === 'continue') p.session = r.session;
        out.push(r.status);
      }
      return out;
    };
    await stepAll(); // join
    srv.tick(301); // advertising closes with 5 phones
    expect(await stepAll()).toEqual(Array(5).fill('Waiting for this round’s key to appear in the public log'));
    wstate = (await witnessOnce(witness, wstate.state)) as typeof wstate;
    expect(wstate).toMatchObject({ ok: true, cosigned: true });
    expect(await stepAll()).toEqual(Array(5).fill('Sharing keys'));
    const entries = (await srv.call('GET', '/v1/log/entries?start=0&end=100')).body.entries;
    expect(entries.filter((e: { type: string }) => e.type === 'slot-key')).toHaveLength(1);
    expect(entries.filter((e: { type: string }) => e.type === 'model')).toHaveLength(1);
  });
});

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
        return { creds: await walletFor(svc, await enrolPhone(svc)), update: clientUpdate(DEFAULT_MODEL, examples, rng)!, session: newSession(`p${i}`), done: false, offline: false };
      }),
    );
    expect((await srv.call('GET', '/v1/secagg/round')).body.round.signed).toBe(true);

    const statuses = new Set<string>();
    for (let iter = 0; iter < 60 && phones.some((p) => !p.done && !p.offline); iter++) {
      for (const p of phones) {
        if (p.done || p.offline) continue;
        const r = await step(http, p.session, p.update, rb, policy, p.creds.wallet);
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
    // Each phone showed exactly one credential, for today's first slot, and still holds the rest.
    for (const p of phones) {
      expect(p.creds.shown.map((c) => [c.token.epoch, c.token.slot])).toEqual([['2026-12-02', 0]]);
      expect(p.creds.held().credentials).toHaveLength(TOKEN_SLOTS - 1);
    }
  });

  it('the server cannot link one phone across rounds: nothing it receives repeats', async () => {
    const svc = enrolmentService();
    const srv = aggregationServer({ roundSize: 5, secaggMinClients: 5 });
    const received: string[][] = [[], []];
    let round = 0;
    const leaves = (v: unknown): string[] =>
      typeof v === 'object' && v !== null ? Object.values(v).flatMap(leaves) : typeof v === 'string' ? [v] : [];
    const http = {
      get: (p: string, t?: string) => srv.call('GET', p, undefined, t),
      post: (p: string, b: unknown, t?: string) => {
        received[round].push(...leaves(b));
        return srv.call('POST', p, b, t);
      },
    };
    const policy = { minClients: 3, authorityPk: AUTHORITY_PK, now: new Date(NOW) };
    const phones = await Promise.all(Array.from({ length: 5 }, async () => walletFor(svc, await enrolPhone(svc))));
    for (round = 0; round < 2; round++) {
      const info = (await srv.call('GET', '/v1/secagg/round')).body.round;
      expect(info).toMatchObject({ signed: true, epoch: '2026-12-02', slot: round });
      const update = clientUpdate(DEFAULT_MODEL, [{ x: [1, 1, 1, 1, 1, 1, 1], y: 1 }], mulberry32(round))!;
      for (const [i, p] of phones.entries())
        expect((await step(http, newSession(`p${i}`), update, rb, policy, p.wallet)).status).toBe('Joined a round');
      srv.tick(301); // nobody shares keys: the round fails and the next slot can open
    }
    const shared = received[1].filter((v) => received[0].includes(v) && !['2026-12-02'].includes(v));
    // Only the slot key (the same for every phone in a slot) could repeat, and here even that differs.
    expect(shared).toEqual([]);
    for (const p of phones) expect(p.shown.map((c) => c.token.slot)).toEqual([0, 1]);
  });

  it('waits for devices rather than burning a slot, and opens slots in order until the day runs out', async () => {
    const svc = enrolmentService();
    const srv = aggregationServer({ secaggMinClients: 5 });
    const first = (await srv.call('GET', '/v1/secagg/round')).body.round;
    expect(first).toMatchObject({ epoch: '2026-12-02', slot: 0 });
    srv.tick(301); // nobody joined: the same round keeps waiting
    expect((await srv.call('GET', '/v1/secagg/round')).body.round.id).toBe(first.id);
    srv.tick(86_400); // the day ends: that round fails and tomorrow starts at slot 0
    expect((await srv.call('GET', '/v1/secagg/round')).body.round).toMatchObject({ epoch: '2026-12-03', slot: 0 });

    // Rounds that fail after devices joined use up their slot; after TOKEN_SLOTS of them, nothing until tomorrow.
    const update = clientUpdate(DEFAULT_MODEL, [{ x: [1, 1, 1, 1, 1, 1, 1], y: 1 }], mulberry32(1))!;
    const http = { get: (p: string, t?: string) => srv.call('GET', p, undefined, t), post: (p: string, b: unknown, t?: string) => srv.call('POST', p, b, t) };
    const day2 = NOW + 86_400_000 + 301_000;
    const phones = await Promise.all(Array.from({ length: 5 }, async () => walletFor(svc, await enrolPhone(svc), day2)));
    const policy = { minClients: 3, authorityPk: AUTHORITY_PK, now: new Date(day2) };
    for (let slot = 0; slot < TOKEN_SLOTS; slot++) {
      expect((await srv.call('GET', '/v1/secagg/round')).body.round).toMatchObject({ epoch: '2026-12-03', slot });
      for (const [i, p] of phones.entries())
        expect((await step(http, newSession(`p${i}`), update, rb, policy, p.wallet)).status).toBe('Joined a round');
      srv.tick(301); // advertising closes with 5 devices
      await srv.call('GET', '/v1/secagg/round');
      srv.tick(301); // nobody shares keys: the round fails
    }
    expect((await srv.call('GET', '/v1/secagg/round')).body).toMatchObject({ round: null, reason: expect.stringMatching(/today/) });
    expect(srv.secagg.status()).toMatchObject({ slotsPerDay: TOKEN_SLOTS, slotsUsedToday: TOKEN_SLOTS });
  });

  it('turns away adverts without a valid credential for this slot, and the same credential twice', async () => {
    const svc = enrolmentService();
    const srv = aggregationServer();
    const round = (await srv.call('GET', '/v1/secagg/round')).body.round;
    const path = `/v1/secagg/rounds/${round.id}/advertise`;
    const { held } = await walletFor(svc, await enrolPhone(svc));
    const cred = (slot: number) => held().credentials.find((c) => c.token.epoch === '2026-12-02' && c.token.slot === slot)!;

    expect((await srv.call('POST', path, advertise(round.id, 7, rb).message)).status).toBe(422); // no credential
    // A credential from a key the server made up itself.
    const rogue = signingKeyPair(rb).secretKey;
    const p = blindRequest('2026-12-02', 0, rb);
    const forged = finishCredential(p, blindSign(rogue, '2026-12-02', 0, p.request.blinded), epochKeyStatement(rogue, '2026-12-02', 0), authorityPkOf(rogue));
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, forged).message)).status).toBe(422);
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, cred(1)).message)).status).toBe(422); // wrong slot
    expect((await srv.call('POST', path, advertise('other-round', 7, rb, cred(0)).message)).status).toBe(422); // replayed
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, cred(0)).message)).status).toBe(201);
    expect((await srv.call('POST', path, advertise(round.id, 7, rb, cred(0)).message)).status).toBe(409);
  });

  it('a phone built for signed rounds will not join an unsigned server (no downgrade)', async () => {
    const svc = enrolmentService();
    const { wallet } = await walletFor(svc, await enrolPhone(svc));
    const srv = aggregationServer({ secaggAuthorityKey: null });
    const http = { get: (p: string, t?: string) => srv.call('GET', p, undefined, t), post: (p: string, b: unknown, t?: string) => srv.call('POST', p, b, t) };
    const update = clientUpdate(DEFAULT_MODEL, [{ x: [1, 1, 1, 1, 1, 1, 1], y: 1 }], mulberry32(1))!;
    const r = await step(http, newSession('x'), update, rb, { minClients: 3, authorityPk: AUTHORITY_PK }, wallet);
    expect(r).toMatchObject({ kind: 'continue', status: 'Waiting for a signed round' });
    expect(srv.secagg.status().current).toMatchObject({ joined: 0 });
  });
});
