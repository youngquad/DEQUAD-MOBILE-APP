import { randomBytes as nodeRandom } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig, type Config } from '../src/config';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { openSecAgg } from '../src/secagg';
import { DEFAULT_MODEL, MODEL_DIM } from '../../src/core/risk';
import {
  advertise,
  maskedInput,
  shareKeys,
  unmask,
  type ClientState,
} from '../../src/core/secagg/protocol';
import { encode } from '../../src/core/secagg/encoding';

const INGEST = 'ingest-k';
const STAFF = 'staff-k';
const ADMIN = 'admin-k';
const rb = (n: number) => new Uint8Array(nodeRandom(n));

function setup(over: Partial<Config> = {}) {
  let clock = Date.UTC(2026, 11, 1, 12);
  const now = () => new Date(clock);
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: INGEST, STAFF_KEYS: STAFF, ADMIN_KEYS: ADMIN, FL_MODE: 'secure' }),
    rateLimitPerMinute: 1_000_000,
    roundSize: 12,
    secaggMinClients: 5,
    ...over,
  };
  const models = openModelStore(':memory:');
  const secagg = openSecAgg(':memory:', { config, models, now });
  const app = createApp({ config, store: openStore(':memory:'), models, secagg, now, clientKey: () => 'c' });
  return { app, models, config, secagg, tick: (s: number) => (clock += s * 1000) };
}
type App = ReturnType<typeof setup>['app'];

const call = async (app: App, method: 'GET' | 'POST', path: string, body?: unknown, token?: string, key = INGEST) => {
  const res = await app.request(path, {
    method,
    headers: {
      authorization: `Bearer ${key}`,
      'content-type': 'application/json',
      ...(token ? { 'x-round-token': token } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let parsed: any = text;
  try {
    parsed = JSON.parse(text);
  } catch {}
  return { status: res.status, body: parsed };
};

interface Device {
  input: number[];
  state: ClientState;
  token: string;
}

/** Drive `inputs.length` devices through a round over HTTP. Devices listed in drop* stop responding at that point. */
async function runRound(
  app: App,
  inputs: number[][],
  opts: { dropAfterShare?: number[]; dropAfterMask?: number[]; tick?: (s: number) => void; tamper?: (y: number[]) => number[] } = {},
) {
  const round = (await call(app, 'GET', '/v1/secagg/round')).body.round;
  expect(round?.phase).toBe('advertise');
  const base = `/v1/secagg/rounds/${round.id}`;
  const devices: Device[] = [];
  for (const input of inputs) {
    const a = advertise(round.id, round.dim, rb);
    const r = await call(app, 'POST', `${base}/advertise`, a.message);
    expect(r.status).toBe(201);
    a.state.index = r.body.index;
    devices.push({ input, state: a.state, token: r.body.token });
  }
  // The round fills up, or the advertise deadline passes.
  if (inputs.length < 12) opts.tick?.(301);

  for (const d of devices) {
    const roster = await call(app, 'GET', `${base}/roster`, undefined, d.token);
    expect(roster.status).toBe(200);
    const s = shareKeys(d.state, roster.body, rb, { minClients: 3 });
    d.state = s.state;
    if (opts.dropAfterShare?.includes(d.state.index!)) continue;
    expect((await call(app, 'POST', `${base}/shares`, s.message, d.token)).status).toBe(201);
  }
  if (opts.dropAfterShare?.length) opts.tick?.(301);

  const live = devices.filter((d) => !opts.dropAfterShare?.includes(d.state.index!));
  for (const d of live) {
    const inbox = await call(app, 'GET', `${base}/inbox`, undefined, d.token);
    expect(inbox.status).toBe(200);
    const m = maskedInput(d.state, inbox.body, d.input);
    d.state = m.state;
    if (opts.dropAfterMask?.includes(d.state.index!)) continue;
    const masked = opts.tamper && d === live[0] ? opts.tamper(m.message.masked) : m.message.masked;
    expect((await call(app, 'POST', `${base}/masked`, { masked }, d.token)).status).toBe(201);
  }
  if (opts.dropAfterMask?.length) opts.tick?.(301);

  const survivors = live.filter((d) => !opts.dropAfterMask?.includes(d.state.index!));
  for (const d of survivors) {
    const s = await call(app, 'GET', `${base}/survivors`, undefined, d.token);
    expect(s.status).toBe(200);
    const u = unmask(d.state, s.body.u3);
    d.state = u.state;
    expect((await call(app, 'POST', `${base}/unmask`, u.message, d.token)).status).toBe(201);
  }
  return { round, devices, survivors, base };
}

const inputsFor = (n: number, seed = 1) =>
  Array.from({ length: n }, (_, i) => Array.from({ length: MODEL_DIM }, (_, j) => Math.sin(seed * 31 + i * 7 + j) * 0.8));

const expectedCandidate = (inputs: number[][], lr = 0.5) =>
  DEFAULT_MODEL.weights.map((w, j) => w - lr * (inputs.reduce((s, x) => s + x[j], 0) / inputs.length));

describe('secure aggregation over HTTP', () => {
  it('advertises secure mode and refuses plain updates', async () => {
    const { app } = setup();
    expect((await call(app, 'GET', '/v1/model')).body.aggregation).toBe('secure');
    const r = await call(app, 'POST', '/v1/model-updates', { updates: [] });
    expect(r.status).toBe(410);
  });

  it('a full round produces a candidate equal to the mean of the inputs', async () => {
    const { app, models } = setup();
    const inputs = inputsFor(12);
    await runRound(app, inputs);
    const cand = models.candidate()!;
    expect(cand).toMatchObject({ version: 2, parentVersion: 1, clients: 12 });
    cand.weights.forEach((w, j) => expect(w).toBeCloseTo(expectedCandidate(inputs)[j], 4));
    expect(cand.note).toContain('Secure aggregation');
  });

  it('survives devices dropping out after sharing keys and after sending updates', async () => {
    const { app, models, tick } = setup();
    const inputs = inputsFor(10, 2);
    const { survivors } = await runRound(app, inputs, { dropAfterShare: [3], dropAfterMask: [5, 8], tick });
    expect(survivors).toHaveLength(7);
    const cand = models.candidate()!;
    expect(cand.clients).toBe(7);
    const used = survivors.map((d) => d.input);
    cand.weights.forEach((w, j) => expect(w).toBeCloseTo(expectedCandidate(used)[j], 4));
  });

  it('cancels the round if too few devices join, and opens a new one', async () => {
    const { app, tick, secagg } = setup();
    const first = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    for (let i = 0; i < 3; i++) await call(app, 'POST', `/v1/secagg/rounds/${first.id}/advertise`, advertise(first.id, 7, rb).message);
    tick(301);
    const next = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    expect(next.id).not.toBe(first.id);
    expect(secagg.status().recent).toEqual([expect.objectContaining({ outcome: 'failed', joined: 3 })]);
  });

  it('fails safely if too many devices vanish (fewer than the threshold remain)', async () => {
    const { app, models, tick, secagg } = setup();
    // 10 devices → threshold 6. Five drop after sharing: only 5 remain.
    const inputs = inputsFor(10, 3);
    const round = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    const base = `/v1/secagg/rounds/${round.id}`;
    const devs: { state: ClientState; token: string }[] = [];
    for (const _ of inputs) {
      const a = advertise(round.id, 7, rb);
      const r = await call(app, 'POST', `${base}/advertise`, a.message);
      a.state.index = r.body.index;
      devs.push({ state: a.state, token: r.body.token });
    }
    tick(301);
    for (const d of devs.slice(0, 5)) {
      const roster = (await call(app, 'GET', `${base}/roster`, undefined, d.token)).body;
      expect(roster.threshold).toBe(6);
      await call(app, 'POST', `${base}/shares`, shareKeys(d.state, roster, rb, { minClients: 3 }).message, d.token);
    }
    tick(301);
    expect((await call(app, 'GET', `${base}/inbox`, undefined, devs[0].token)).status).toBe(410);
    expect(models.candidate()).toBeNull();
    expect(secagg.status().recent[0]).toMatchObject({ outcome: 'failed', sharedKeys: 5 });
  });

  it('deletes keys, shares and masked inputs once a round ends', async () => {
    const { app, devices } = await (async () => {
      const s = setup();
      return { app: s.app, ...(await runRound(s.app, inputsFor(12, 4))) };
    })();
    // The participant tokens no longer resolve: the round's rows are gone.
    const r = await call(app, 'GET', `/v1/secagg/rounds/${(devices[0].state.roundId)}/survivors`, undefined, devices[0].token);
    expect(r.status).toBe(410);
  });

  it('does not open a new round while a candidate awaits review, then opens one for the promoted model', async () => {
    const { app } = setup({ auditRounds: 0 });
    await runRound(app, inputsFor(12, 5));
    expect((await call(app, 'GET', '/v1/secagg/round')).body.round).toBeNull();
    expect((await call(app, 'POST', '/v1/model/candidates/2/promote', undefined, undefined, ADMIN)).status).toBe(200);
    const next = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    expect(next).toMatchObject({ phase: 'advertise', modelVersion: 2 });
  });

  it('rejects malformed messages, unknown participants and unmask responses that reveal too much', async () => {
    const { app } = setup({ roundSize: 5 });
    const round = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    const base = `/v1/secagg/rounds/${round.id}`;
    expect((await call(app, 'POST', `${base}/advertise`, { cPk: 'zz', sPk: 'yy' })).status).toBe(422);
    expect((await call(app, 'POST', `${base}/advertise`, { ...advertise(round.id, 7, rb).message, deviceId: 'x' })).status).toBe(422);
    expect((await call(app, 'GET', `${base}/roster`, undefined, 'not-a-token')).status).toBe(404);
    expect((await call(app, 'GET', `${base}/roster`, undefined, undefined, STAFF)).status).toBe(401);

    const { survivors, devices } = await (async () => {
      // Use the already-open round: runRound fetches it again.
      return runRoundUntilUnmask(app, base, round, 5);
    })();
    // One device tries to hand over a b share AND an s share for the same peer.
    const d = survivors[0];
    const u = unmask(d.state, survivors.map((s) => s.state.index!)).message;
    const greedy = { bShares: u.bShares, sShares: [{ of: devices[1].state.index, share: u.bShares[0].share }] };
    const r = await call(app, 'POST', `${base}/unmask`, greedy, d.token);
    expect(r.status).toBe(422);
  });

  it('auto-rejects an aggregate no honest group could produce (a device ignoring the clamp)', async () => {
    const { app, models } = setup();
    // Add 2^30 to one masked coordinate: invisible to the server until the sum is unmasked.
    await runRound(app, inputsFor(12, 6), { tamper: (y) => y.map((v, j) => (j === 0 ? (v + 2 ** 30) >>> 0 : v)) });
    expect(models.candidate()).toBeNull();
    expect(models.history(1)[0]).toMatchObject({ status: 'rejected' });
    expect(models.history(1)[0].note).toContain('outside the range');
  });

  it('a device that stays within the clamp can still bias the candidate, up to the step limit (known limitation)', async () => {
    const { app, models } = setup();
    const inputs = inputsFor(12, 7);
    // Shift coordinate 0 by +8 (the clamp) instead of its honest value.
    await runRound(app, inputs, {
      tamper: (y) => {
        const evil = Array.from(encode([8 - inputs[0][0], 0, 0, 0, 0, 0, 0]));
        return y.map((v, j) => (v + evil[j]) >>> 0);
      },
    });
    const cand = models.candidate() ?? models.history(1)[0];
    const shift = Math.abs(cand.weights[0] - expectedCandidate(inputs)[0]);
    // 0.5 × (8 − x)/12 ≈ 0.3: far more than the trimmed mean allows in plain mode,
    // but the step limit and admin review still apply.
    expect(shift).toBeGreaterThan(0.2);
    expect(cand.stepNorm ?? 0).toBeLessThanOrEqual(1);
  });

  it('staff can see round progress but not round contents', async () => {
    const { app } = setup();
    const round = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    await call(app, 'POST', `/v1/secagg/rounds/${round.id}/advertise`, advertise(round.id, 7, rb).message);
    const s = (await call(app, 'GET', '/v1/model/status', undefined, undefined, STAFF)).body;
    expect(s.aggregation).toMatchObject({ mode: 'secure', current: { phase: 'advertise', joined: 1 } });
    expect(JSON.stringify(s.aggregation)).not.toContain(round.id);
  });
});

/** Joins `n` devices to an already-open round and runs them up to (not including) unmasking. */
async function runRoundUntilUnmask(app: App, base: string, round: { id: string; dim: number }, n: number) {
  const devices: Device[] = [];
  for (const input of inputsFor(n, 9)) {
    const a = advertise(round.id, round.dim, rb);
    const r = await call(app, 'POST', `${base}/advertise`, a.message);
    a.state.index = r.body.index;
    devices.push({ input, state: a.state, token: r.body.token });
  }
  for (const d of devices) {
    const roster = (await call(app, 'GET', `${base}/roster`, undefined, d.token)).body;
    const s = shareKeys(d.state, roster, rb, { minClients: 3 });
    d.state = s.state;
    await call(app, 'POST', `${base}/shares`, s.message, d.token);
  }
  for (const d of devices) {
    const inbox = (await call(app, 'GET', `${base}/inbox`, undefined, d.token)).body;
    const m = maskedInput(d.state, inbox, d.input);
    d.state = m.state;
    await call(app, 'POST', `${base}/masked`, m.message, d.token);
  }
  return { devices, survivors: devices };
}

describe('phone session driver against the real server', () => {
  it('twelve phones contribute real noised updates; one goes offline mid-round', async () => {
    const { app, models, tick } = setup();
    const { clientUpdate } = await import('../../src/core/federated');
    const { mulberry32, gaussian } = await import('../../src/core/privacy');
    const { newSession, step } = await import('../../src/core/secagg/session');
    const http = {
      get: (path: string, token?: string) => call(app, 'GET', path, undefined, token),
      post: (path: string, body: unknown, token?: string) => call(app, 'POST', path, body, token),
    };
    const rng = mulberry32(42);
    const phones = Array.from({ length: 12 }, (_, i) => {
      const examples = Array.from({ length: 8 }, () => ({
        x: [1, ...Array.from({ length: MODEL_DIM - 2 }, () => Math.abs(gaussian(rng))), 1],
        y: (rng() < 0.3 ? 1 : 0) as 0 | 1,
      }));
      return { update: clientUpdate(DEFAULT_MODEL, examples, rng)!, session: newSession(`item-${i}`), done: false, offline: false };
    });

    for (let iter = 0; iter < 40 && phones.some((p) => !p.done && !p.offline); iter++) {
      for (const p of phones) {
        if (p.done || p.offline) continue;
        const r = await step(http, p.session, p.update, rb, { minClients: 3 });
        if (r.kind === 'continue') {
          p.session = r.session;
          // Phone 5 loses signal right after sharing its keys.
          if (p === phones[5] && r.session.client?.phase === 'shared' && !r.session.outgoing) p.offline = true;
        } else {
          expect(r.kind).toBe('done');
          p.done = true;
        }
      }
      if (phones.filter((p) => !p.done && !p.offline).every((p) => p.session.client?.phase === 'masked' && !p.session.outgoing)) tick(301);
    }
    expect(phones.filter((p) => p.done)).toHaveLength(11);
    const cand = models.candidate()!;
    expect(cand.clients).toBe(11);
    const used = phones.filter((p) => p.done).map((p) => p.update.delta);
    cand.weights.forEach((w, j) => expect(w).toBeCloseTo(expectedCandidate(used)[j], 4));
  });
});

describe('web builds', () => {
  it('CORS lets browsers send the round token header', async () => {
    const { app } = setup({ corsOrigins: ['http://localhost:8765'] });
    const res = await app.request('/v1/secagg/round', {
      method: 'OPTIONS',
      headers: {
        origin: 'http://localhost:8765',
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'authorization,x-round-token',
      },
    });
    expect(res.headers.get('access-control-allow-headers')?.toLowerCase()).toContain('x-round-token');
  });
});

describe('rate limiting', () => {
  it('limits round participants per token, so phones behind one campus IP do not starve each other', async () => {
    const { app } = setup({ rateLimitPerMinute: 2 }); // 8 secure-aggregation requests per minute per key
    const round = (await call(app, 'GET', '/v1/secagg/round')).body.round;
    const tokens: string[] = [];
    for (let i = 0; i < 3; i++)
      tokens.push((await call(app, 'POST', `/v1/secagg/rounds/${round.id}/advertise`, advertise(round.id, 7, rb).message)).body.token);
    for (const t of tokens)
      for (let i = 0; i < 8; i++) expect((await call(app, 'GET', `/v1/secagg/rounds/${round.id}/roster`, undefined, t)).status).toBe(425);
    expect((await call(app, 'GET', `/v1/secagg/rounds/${round.id}/roster`, undefined, tokens[0])).status).toBe(429);
  });
});
