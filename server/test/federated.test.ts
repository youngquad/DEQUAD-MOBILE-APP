import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { loadConfig, type Config } from '../src/config';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { clientUpdate, DEFAULT_DP, maxPlausibleNorm, type LabelledExample } from '../../src/core/federated';
import { mulberry32, gaussian, type Rng } from '../../src/core/privacy';
import { DEFAULT_MODEL, MODEL_DIM, predict, type RiskModel } from '../../src/core/risk';

const INGEST = 'ingest-k';
const STAFF = 'staff-k';
const ADMIN = 'admin-k';

function setup(over: Partial<Config> = {}, env: Record<string, string> = {}) {
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: INGEST, STAFF_KEYS: STAFF, ADMIN_KEYS: ADMIN, ...env }),
    rateLimitPerMinute: 1_000_000,
    roundSize: 50,
    ...over,
  };
  const models = openModelStore(':memory:');
  const app = createApp({ config, store: openStore(':memory:'), models, clientKey: () => 'c' });
  return { app, models, config };
}

type App = ReturnType<typeof setup>['app'];
const send = (app: App, updates: unknown[], key = INGEST) =>
  app.request('/v1/model-updates', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
    body: JSON.stringify({ updates }),
  });
const get = (app: App, path: string, key = STAFF) => app.request(path, { headers: { authorization: `Bearer ${key}` } });
const postAs = (app: App, path: string, key: string) =>
  app.request(path, { method: 'POST', headers: { authorization: `Bearer ${key}` } });

/** Synthetic ground truth: students' real difficulty depends more on mood drift than the starting model assumes. */
const TRUE_WEIGHTS = [-2.6, 0.5, 0.4, 0.2, 1.6, 0.3, 0.8];
function sampleExamples(n: number, rng: Rng): LabelledExample[] {
  return Array.from({ length: n }, () => {
    const x = [1, ...Array.from({ length: MODEL_DIM - 2 }, () => Math.max(0, gaussian(rng) * 1.2)), Math.floor(rng() * 3)];
    const y = rng() < predict({ version: 0, weights: TRUE_WEIGHTS }, x) ? 1 : 0;
    return { x, y: y as 0 | 1 };
  });
}
function logLoss(model: RiskModel, data: LabelledExample[]) {
  return (
    -data.reduce((s, { x, y }) => {
      const p = Math.min(1 - 1e-9, Math.max(1e-9, predict(model, x)));
      return s + (y ? Math.log(p) : Math.log(1 - p));
    }, 0) / data.length
  );
}

const honest = (model: RiskModel, rng: Rng) => clientUpdate(model, sampleExamples(8, rng), rng)!;

describe('model distribution', () => {
  it('serves the active model and DP policy to apps', async () => {
    const { app } = setup();
    const res = await get(app, '/v1/model', INGEST);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      version: 1,
      weights: DEFAULT_MODEL.weights,
      dp: { clipNorm: 1, noiseMultiplier: 1 },
      aggregation: 'plain',
    });
    expect((await app.request('/v1/model')).status).toBe(401);
  });
});

describe('update validation', () => {
  const base = () => honest(DEFAULT_MODEL, mulberry32(1));

  it('accepts an honest update', async () => {
    const { app, models } = setup();
    expect((await send(app, [base()])).status).toBe(202);
    expect(models.pendingCount(1)).toBe(1);
  });

  it.each([
    [{ deviceId: 'abc' }, 'deviceId'],
    [{ noiseMultiplier: 0.1 }, 'DP parameters'],
    [{ clipNorm: 100 }, 'DP parameters'],
    [{ exampleBucket: 3 }, 'exampleBucket'],
    [{ delta: [1, 2, 3] }, 'delta must be'],
    [{ delta: [0, 0, 0, 0, 0, 0, '1'] }, 'delta must be'],
    [{ delta: Array(MODEL_DIM).fill(50) }, 'implausibly large'],
    [{ schemaVersion: 2 }, 'schemaVersion'],
  ])('rejects %j', async (over, msg) => {
    const { app } = setup();
    const res = await send(app, [{ ...base(), ...over }]);
    expect(res.status).toBe(422);
    expect((await res.json()).error).toContain(msg);
  });

  it('rejects updates for a stale model with 409 and the active version', async () => {
    const { app } = setup();
    const res = await send(app, [{ ...base(), modelVersion: 7 }]);
    expect(res.status).toBe(409);
    expect((await res.json()).activeVersion).toBe(1);
  });

  it('only accepts updates with the ingest key', async () => {
    const { app } = setup();
    expect((await send(app, [base()], STAFF)).status).toBe(401);
  });

  it('stops accepting when too many updates are pending', async () => {
    const { app } = setup({ roundSize: 1000, flMaxPending: 3 });
    const rng = mulberry32(2);
    expect((await send(app, [honest(DEFAULT_MODEL, rng), honest(DEFAULT_MODEL, rng), honest(DEFAULT_MODEL, rng)])).status).toBe(202);
    expect((await send(app, [honest(DEFAULT_MODEL, rng)])).status).toBe(503);
  });
});

describe('rounds and promotion', () => {
  async function fillRound(app: App, model: RiskModel, n: number, rng: Rng) {
    for (let i = 0; i < n; i += 5) {
      const res = await send(app, Array.from({ length: Math.min(5, n - i) }, () => honest(model, rng)));
      expect(res.status).toBe(202);
    }
  }

  it('creates a candidate but keeps serving the active model until an admin promotes it', async () => {
    const { app } = setup();
    await fillRound(app, DEFAULT_MODEL, 50, mulberry32(3));

    const status = await (await get(app, '/v1/model/status')).json();
    expect(status.candidate).toMatchObject({ version: 2, status: 'candidate', parentVersion: 1, clients: 50 });
    expect(status.pendingUpdates).toBe(0);
    expect((await (await get(app, '/v1/model', INGEST)).json()).version).toBe(1);

    // Staff can look but not promote.
    expect((await postAs(app, '/v1/model/candidates/2/promote', STAFF)).status).toBe(401);
    expect((await postAs(app, '/v1/model/candidates/2/promote', ADMIN)).status).toBe(200);
    expect((await (await get(app, '/v1/model', INGEST)).json()).version).toBe(2);

    // Updates computed against the old model are now stale.
    expect((await send(app, [honest(DEFAULT_MODEL, mulberry32(4))])).status).toBe(409);
  });

  it('does not run another round while a candidate awaits review', async () => {
    const { app, models } = setup();
    const rng = mulberry32(5);
    await fillRound(app, DEFAULT_MODEL, 50, rng);
    await fillRound(app, DEFAULT_MODEL, 50, rng);
    expect(models.history(10).filter((m) => m.status === 'candidate')).toHaveLength(1);
    expect(models.pendingCount(1)).toBe(50);
  });

  it('rejecting a candidate lets the waiting updates form the next round', async () => {
    const { app, models } = setup();
    const rng = mulberry32(6);
    await fillRound(app, DEFAULT_MODEL, 50, rng);
    await fillRound(app, DEFAULT_MODEL, 50, rng);
    expect((await postAs(app, '/v1/model/candidates/2/reject', ADMIN)).status).toBe(200);
    expect(models.get(2)!.status).toBe('rejected');
    expect(models.candidate()?.version).toBe(3);
  });

  it('promotion is disabled when no admin keys are configured', async () => {
    const config = { ...loadConfig({ INGEST_KEYS: INGEST, STAFF_KEYS: STAFF }), rateLimitPerMinute: 1e6, roundSize: 50 };
    const models = openModelStore(':memory:');
    const app = createApp({ config, store: openStore(':memory:'), models, clientKey: () => 'c' });
    await fillRound(app, DEFAULT_MODEL, 50, mulberry32(7));
    expect((await postAs(app, '/v1/model/candidates/2/promote', STAFF)).status).toBe(403);
  });

  it('a minority of maximal poisoned updates barely moves the candidate', async () => {
    const run = async (poisoned: number) => {
      const { app, models } = setup();
      const rng = mulberry32(8);
      await fillRound(app, DEFAULT_MODEL, 50 - poisoned, rng);
      // Attacker: largest norm the server accepts, all pushing the bias weight down (fewer students flagged).
      const bound = maxPlausibleNorm(DEFAULT_DP) * 0.99;
      const evil = { ...honest(DEFAULT_MODEL, rng), delta: [bound, 0, 0, 0, 0, 0, 0] };
      for (let i = 0; i < poisoned; i++) expect((await send(app, [evil])).status).toBe(202);
      return models.candidate()!.weights;
    };
    const clean = await run(0);
    const attacked = await run(4); // 8% of the round
    // A plain mean would shift the bias by lr × 4/50 × bound ≈ 0.25; the trimmed mean keeps it far smaller.
    expect(Math.abs(attacked[0] - clean[0])).toBeLessThan(0.1);
  });

  it('improves the shared model over several promoted rounds (synthetic ground truth)', async () => {
    const { app } = setup({ roundSize: 200 });
    const rng = mulberry32(9);
    const holdout = sampleExamples(5000, mulberry32(99));
    let model: RiskModel = DEFAULT_MODEL;
    const before = logLoss(model, holdout);
    for (let round = 0; round < 8; round++) {
      await fillRound(app, model, 200, rng);
      const status = await (await get(app, '/v1/model/status')).json();
      expect(status.candidate, `round ${round}: ${status.history[0]?.note}`).not.toBeNull();
      await postAs(app, `/v1/model/candidates/${status.candidate.version}/promote`, ADMIN);
      model = await (await get(app, '/v1/model', INGEST)).json();
    }
    const after = logLoss(model, holdout);
    expect(after).toBeLessThan(before);
    // The mood weight (index 4), under-weighted at the start, should have moved towards the truth.
    expect(model.weights[4]).toBeGreaterThan(DEFAULT_MODEL.weights[4]);
  });
});

describe('model status', () => {
  it('reports privacy parameters honestly, and is readable by staff and admins only', async () => {
    const { app } = setup();
    const s = await (await get(app, '/v1/model/status')).json();
    expect(s.privacy.noiseMultiplier).toBe(1);
    expect(s.privacy.indicativeEpsilonPerUpdate).toBeGreaterThan(1);
    expect(s.privacy.note).toContain('indicative');
    expect((await get(app, '/v1/model/status', ADMIN)).status).toBe(200);
    expect((await get(app, '/v1/model/status', INGEST)).status).toBe(401);
  });
});
