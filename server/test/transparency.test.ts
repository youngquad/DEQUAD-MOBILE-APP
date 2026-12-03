/**
 * Transparency log over HTTP: models, audit candidates and the OHTTP key are
 * logged; witnesses cosign only consistent checkpoints; phones accept only
 * what is in a cosigned checkpoint.
 */
import { randomBytes as nodeRandom } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig, type Config } from '../src/config';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { openSecAgg } from '../src/secagg';
import { openTransparencyLog } from '../src/translog';
import { witnessOnce, witnessPublicKey, type WitnessState } from '../src/witness';
import { modelEntry, verifyLogged, type LogTrust } from '../../src/core/transparency/log';
import { DEFAULT_MODEL } from '../../src/core/risk';

const LOG = nodeRandom(32).toString('hex');
const W1 = nodeRandom(32).toString('hex');
const W2 = nodeRandom(32).toString('hex');
const logPk = witnessPublicKey(LOG);
const trust: LogTrust = { logPk, witnesses: [witnessPublicKey(W1), witnessPublicKey(W2)], threshold: 2 };

function server(over: Partial<Config> = {}, logPath = ':memory:') {
  let clock = Date.UTC(2026, 11, 2, 12);
  const now = () => new Date(clock);
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: 'ingest', STAFF_KEYS: 'staff', ADMIN_KEYS: 'admin', FL_MODE: 'secure' }),
    rateLimitPerMinute: 1e6,
    roundSize: 12,
    secaggMinClients: 5,
    logKey: LOG,
    logWitnessKeys: trust.witnesses,
    ...over,
  };
  const models = openModelStore(':memory:');
  const log = openTransparencyLog(logPath, { secretKey: LOG, witnesses: trust.witnesses, now });
  const app = createApp({ config, store: openStore(':memory:'), models, secagg: openSecAgg(':memory:', { config, models, now }), log, now, clientKey: () => 'c' });
  const get = async (path: string, key = 'ingest') => {
    const res = await app.request(path, { headers: { authorization: `Bearer ${key}` } });
    return { status: res.status, body: (await res.json()) as any };
  };
  const fetchApp = ((url: string, init?: RequestInit) => {
    const u = new URL(url);
    return app.request(u.pathname + u.search, init);
  }) as typeof fetch;
  const witness = (secretKey: string) => ({ logUrl: 'http://log.test', logPk, secretKey, fetch: fetchApp });
  return { app, models, log, get, witness, tick: (s: number) => (clock += s * 1000) };
}

async function cosignAll(s: ReturnType<typeof server>, states: (WitnessState | null)[] = [null, null]) {
  return Promise.all([W1, W2].map(async (w, i) => {
    const r = await witnessOnce(s.witness(w), states[i]);
    expect(r.ok, !r.ok ? r.error : '').toBe(true);
    return r.state!;
  }));
}

describe('transparency log', () => {
  it('logs the active model; phones accept it only once both witnesses have cosigned', async () => {
    const s = server();
    const before = (await s.get('/v1/model')).body;
    const entry = modelEntry({ version: before.version, weights: before.weights }, 'active');
    expect(verifyLogged(entry, before.log, trust)).toBe(false); // nobody has cosigned yet
    expect(verifyLogged(entry, before.log, { ...trust, threshold: 0 })).toBe(true);
    await cosignAll(s);
    const after = (await s.get('/v1/model')).body;
    expect(verifyLogged(entry, after.log, trust)).toBe(true);
    // A model the log never saw can't borrow the proof.
    expect(verifyLogged(modelEntry({ version: 1, weights: DEFAULT_MODEL.weights.map((w) => w + 1) }, 'active'), after.log, trust)).toBe(false);
  });

  it('logs a candidate before phones are asked to audit it, and its promotion', async () => {
    const s = server();
    let states = await cosignAll(s);
    s.models.insertModel({ version: 2, weights: DEFAULT_MODEL.weights.map((w) => w * 0.9), status: 'candidate', parentVersion: 1, clients: 12, stepNorm: 0.1, note: null });
    await s.get('/v1/secagg/round'); // any request phones or witnesses make picks it up
    states = await cosignAll(s, states);
    const m = (await s.get('/v1/model')).body;
    expect(m.audit.version).toBe(2);
    expect(verifyLogged(modelEntry(m.audit, 'candidate'), m.auditLog, trust)).toBe(true);
    expect((await s.app.request('/v1/model/candidates/2/promote', { method: 'POST', headers: { authorization: 'Bearer admin' } })).status).toBe(200);
    await s.get('/v1/model');
    await cosignAll(s, states);
    const promoted = (await s.get('/v1/model')).body;
    expect(promoted.version).toBe(2);
    expect(verifyLogged(modelEntry(promoted, 'active'), promoted.log, trust)).toBe(true);
    const status = (await s.get('/v1/model/status', 'staff')).body.transparency;
    expect(status).toMatchObject({ size: 3, witnesses: 2, cosignatures: 2, problems: [] });
  });

  it('witnesses refuse a log that rewrites history, and stop at a rollback', async () => {
    const a = server();
    a.models.insertModel({ version: 2, weights: [0, 0, 0, 0, 0, 0, 0], status: 'candidate', parentVersion: 1, clients: 12, stepNorm: 0.1, note: null });
    await a.get('/v1/model');
    const [seen] = await cosignAll(a);
    expect(seen.size).toBe(2);
    // Same log key, different history: what a server showing different phones different logs would need.
    const b = server();
    b.models.insertModel({ version: 2, weights: [1, 1, 1, 1, 1, 1, 1], status: 'candidate', parentVersion: 1, clients: 12, stepNorm: 0.1, note: null });
    await b.get('/v1/model');
    const fork = await witnessOnce(b.witness(W1), seen);
    expect(fork).toMatchObject({ ok: false, alarm: true, error: expect.stringMatching(/fork/) });
    // A fresh log (size 1) is smaller than what the witness already cosigned.
    const c = server();
    expect(await witnessOnce(c.witness(W1), seen)).toMatchObject({ ok: false, alarm: true, error: expect.stringMatching(/rollback/) });
    // Grow b past a's size: the consistency proof can't link it to a's history.
    b.log.append({ type: 'ohttp-key', keyConfig: 'aa' });
    expect(await witnessOnce(b.witness(W1), seen)).toMatchObject({ ok: false, alarm: true, error: expect.stringMatching(/does not extend/) });
  });

  it('accepts cosignatures only from listed witnesses, for checkpoints it issued', async () => {
    const s = server();
    const stranger = nodeRandom(32).toString('hex');
    expect(await witnessOnce(s.witness(stranger), null)).toMatchObject({ ok: false, error: 'cosign: HTTP 403' });
    const post = (b: unknown) => s.app.request('/v1/log/cosign', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
    expect((await post({ size: 1, witness: witnessPublicKey(W1), sig: '00'.repeat(64) })).status).toBe(403);
    expect((await post({ nope: 1 })).status).toBe(422);
    expect((await s.app.request('/v1/log/entries?start=0&end=5000')).status).toBe(400);
  });

  it('logs the OHTTP gateway key so phones can check a key they fetched', async () => {
    const s = server({ ohttpKey: { keyId: 1, secretKey: nodeRandom(32).toString('hex') } });
    await cosignAll(s);
    const r = (await s.get('/v1/log/ohttp-key')).body;
    const keys = new Uint8Array(await (await s.app.request('/ohttp-keys')).arrayBuffer());
    expect(r.keyConfig).toBe(Buffer.from(keys).toString('hex'));
    expect(verifyLogged({ type: 'ohttp-key', keyConfig: r.keyConfig }, r.log, trust)).toBe(true);
  });

  it('keeps the log across restarts', async () => {
    const path = `/tmp/claude-0/translog-${nodeRandom(4).toString('hex')}.db`;
    const a = server({}, path);
    a.models.insertModel({ version: 2, weights: [0, 0, 0, 0, 0, 0, 0], status: 'candidate', parentVersion: 1, clients: 12, stepNorm: 0.1, note: null });
    await a.get('/v1/model');
    const [seen] = await cosignAll(a);
    a.log.close();
    const again = openTransparencyLog(path, { secretKey: LOG, witnesses: trust.witnesses, now: () => new Date() });
    expect(again.latest().checkpoint).toMatchObject({ size: seen.size, root: seen.root });
    expect(again.latest().cosignatures).toHaveLength(2);
    again.close();
  });
});
