/**
 * Federated fairness audit: after a training round produces a candidate, phones
 * score it on their own labelled weeks and the per-group counts are summed with
 * secure aggregation, plus distributed DP noise, into a report for staff.
 */
import { randomBytes as nodeRandom } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig, type Config } from '../src/config';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { openSecAgg } from '../src/secagg';
import {
  AUDIT_DIM,
  AUDIT_GROUPS,
  AUDIT_K,
  AUDIT_SCALE,
  auditContribution,
  auditVector,
} from '../../src/core/audit';
import { clientUpdate, type LabelledExample } from '../../src/core/federated';
import { gaussian, mulberry32 } from '../../src/core/privacy';
import { DEFAULT_MODEL, MODEL_DIM, type RiskModel } from '../../src/core/risk';
import { advertise, maskedInput, shareKeys, unmask } from '../../src/core/secagg/protocol';
import { newSession, step, type Contribution } from '../../src/core/secagg/session';
import type { PersonaContext } from '../../src/core/types';

const INGEST = 'ingest-k';
const ADMIN = 'admin-k';
const rb = (n: number) => new Uint8Array(nodeRandom(n));

function setup(over: Partial<Config> = {}) {
  let clock = Date.UTC(2026, 11, 1, 12);
  const now = () => new Date(clock);
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: INGEST, STAFF_KEYS: 'staff-k', ADMIN_KEYS: ADMIN, FL_MODE: 'secure' }),
    rateLimitPerMinute: 1_000_000,
    roundSize: 12,
    secaggMinClients: 5,
    ...over,
  };
  const models = openModelStore(':memory:');
  const secagg = openSecAgg(':memory:', { config, models, now });
  const app = createApp({ config, store: openStore(':memory:'), models, secagg, now, clientKey: () => 'c' });
  const call = async (method: 'GET' | 'POST', path: string, body?: unknown, token?: string, key = INGEST) => {
    const res = await app.request(path, {
      method,
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', ...(token ? { 'x-round-token': token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json()) as any };
  };
  return { call, models, secagg };
}
type Call = ReturnType<typeof setup>['call'];
const http = (call: Call) => ({ get: (p: string, t?: string) => call('GET', p, undefined, t), post: (p: string, b: unknown, t?: string) => call('POST', p, b, t) });

/** Drive phones through whatever round is open, with the real phone state machine. */
async function drive(call: Call, items: Contribution[]) {
  const phones = items.map((c, i) => ({ c, session: newSession(`p${i}`), result: null as null | { kind: string; status: string } }));
  for (let iter = 0; iter < 40 && phones.some((p) => !p.result); iter++)
    for (const p of phones) {
      if (p.result) continue;
      const r = await step(http(call), p.session, p.c, rb, { minClients: 3 });
      if (r.kind === 'continue') {
        p.session = r.session;
        if (r.waitMs >= 15 * 60_000) p.result = r; // idle: this phone has nothing to join
      } else p.result = r;
    }
  return phones.map((p) => p.result!);
}

const rng = mulberry32(11);
const examples = (n = AUDIT_K): LabelledExample[] =>
  Array.from({ length: n }, () => ({
    x: [1, ...Array.from({ length: MODEL_DIM - 2 }, () => Math.abs(gaussian(rng))), 1],
    y: (rng() < 0.3 ? 1 : 0) as 0 | 1,
  }));
const persona = (i: number): PersonaContext => ({
  commuter: i % 2 === 0,
  partTimeOrCarer: i % 3 === 0,
  neurodivergent: i % 4 === 0,
  firstGeneration: i % 5 === 0,
});

async function trainCandidate(call: Call) {
  const updates = Array.from({ length: 12 }, () => clientUpdate(DEFAULT_MODEL, examples(), rng)!);
  const results = await drive(call, updates);
  expect(results.every((r) => r.kind === 'done')).toBe(true);
}

describe('federated fairness audit', () => {
  it('opens audit rounds for a candidate and tells phones what to score', async () => {
    const { call, models } = setup();
    await trainCandidate(call);
    const cand = models.candidate()!;
    const m = (await call('GET', '/v1/model')).body;
    expect(m.version).toBe(1);
    expect(m.audit).toMatchObject({ version: cand.version, weights: cand.weights });
    const round = (await call('GET', '/v1/secagg/round')).body.round;
    expect(round).toMatchObject({ purpose: 'audit', dim: AUDIT_DIM, modelVersion: 1, targetVersion: cand.version });
    expect(round.sigma).toBeGreaterThan(8);
    // A training update can't sneak into an audit round, and vice versa.
    const update = clientUpdate(DEFAULT_MODEL, examples(), rng)!;
    expect(await step(http(call), newSession('x'), update, rb, { minClients: 3 })).toMatchObject({ status: 'Waiting for a training round' });
  });

  it('sums the exact per-group counts (noise-free inputs) into the candidate’s report', async () => {
    const { call, models, secagg } = setup({ auditRounds: 1 });
    await trainCandidate(call);
    const cand = models.candidate()! as RiskModel;
    const data = Array.from({ length: 12 }, (_, i) => ({ ex: examples(), p: persona(i) }));
    const clean = data.map((d) => auditVector(DEFAULT_MODEL, cand, d.ex, d.p));
    // Drive the protocol by hand so no noise is added, and compare with the plain sum.
    const round = (await call('GET', '/v1/secagg/round')).body.round;
    const base = `/v1/secagg/rounds/${round.id}`;
    const devs = [];
    for (const v of clean) {
      const a = advertise(round.id, round.dim, rb);
      const r = await call('POST', `${base}/advertise`, a.message);
      a.state.index = r.body.index;
      devs.push({ v, state: a.state, token: r.body.token as string });
    }
    for (const d of devs) {
      const s = shareKeys(d.state, (await call('GET', `${base}/roster`, undefined, d.token)).body, rb, { minClients: 3 });
      d.state = s.state;
      await call('POST', `${base}/shares`, s.message, d.token);
    }
    for (const d of devs) {
      const m = maskedInput(d.state, (await call('GET', `${base}/inbox`, undefined, d.token)).body, d.v.map((x) => x * AUDIT_SCALE));
      d.state = m.state;
      await call('POST', `${base}/masked`, m.message, d.token);
    }
    for (const d of devs) {
      const u = unmask(d.state, (await call('GET', `${base}/survivors`, undefined, d.token)).body.u3);
      expect((await call('POST', `${base}/unmask`, u.message, d.token)).status).toBe(201);
    }
    const report = secagg.fairnessReport(cand.version)!;
    expect(report).toMatchObject({ candidateVersion: cand.version, activeVersion: 1, rounds: 1, roundsPlanned: 1, phones: 12 });
    const members = (g: string) => data.filter((d) => g === 'all_students' || d.p[g as keyof PersonaContext]).length;
    for (const g of report.groups) expect(g.weeks).toBe(members(g.group) * AUDIT_K);
    expect(report.groups.map((g) => g.group)).toEqual([...AUDIT_GROUPS]);
    // Audits for this candidate are done: no more rounds until it is decided.
    expect((await call('GET', '/v1/secagg/round')).body.round).toBeNull();
    expect((await call('GET', '/v1/model')).body.audit).toBeUndefined();
    const status = (await call('GET', '/v1/model/status', undefined, undefined, ADMIN)).body;
    expect(status.fairness).toMatchObject({ auditing: false, report: { rounds: 1 } });
  });

  it('phones join with their own noised counts, once, and the report counts them', async () => {
    const { call, models, secagg } = setup({ auditRounds: 2 });
    await trainCandidate(call);
    const cand = models.candidate()!;
    const items = Array.from({ length: 12 }, (_, i) => auditContribution(DEFAULT_MODEL, cand, examples(), persona(i))!);
    expect(items[0]).toMatchObject({ purpose: 'audit', modelVersion: cand.version, activeVersion: 1, sensitivityOverSigma: 1 });
    const results = await drive(call, items);
    expect(results.every((r) => r.kind === 'done')).toBe(true);
    const report = secagg.fairnessReport(cand.version)!;
    expect(report).toMatchObject({ rounds: 1, phones: 12 });
    expect(report.noiseStd).toBeGreaterThan(50); // the DP noise is real, and reported
    // The second round is still wanted; a phone that refuses the noise level stays out.
    const stingy = { ...items[0], sigma: 1e6 };
    expect(await step(http(call), newSession('s'), stingy, rb, { minClients: 3 })).toMatchObject({
      status: 'The audit round asks for less noise than this device allows',
    });
  });

  it('an audit round ends without a report if the candidate is decided meanwhile', async () => {
    const { call, models, secagg } = setup();
    await trainCandidate(call);
    const cand = models.candidate()!;
    const round = (await call('GET', '/v1/secagg/round')).body.round;
    expect(round.purpose).toBe('audit');
    expect((await call('POST', `/v1/model/candidates/${cand.version}/promote`, undefined, undefined, ADMIN)).status).toBe(200);
    // The next request sees a training round for the new model; the audit round was closed.
    const next = (await call('GET', '/v1/secagg/round')).body.round;
    expect(next).toMatchObject({ purpose: 'update', modelVersion: cand.version });
    expect(secagg.status().recent[0]).toMatchObject({ outcome: 'failed', purpose: 'audit' });
    expect(secagg.fairnessReport(cand.version)).toBeNull();
  });
});
