import { describe, expect, it } from 'vitest';
import { createApp, isoWeekMonday, windowWeeks } from '../src/app';
import type { Config } from '../src/config';
import { loadConfig } from '../src/config';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { mulberry32, privatiseTrigger } from '../../src/core/privacy';
import { isoWeek, addDays } from '../../src/core/time';
import type { InterventionId, RiskBand, RiskFactor } from '../../src/core/types';

const NOW = new Date('2026-12-02T12:00:00Z');
const LAST_WEEK = isoWeek(addDays(NOW, -7));
const INGEST = 'ingest-test-key';
const STAFF = 'staff-test-key';

function setup(over: Partial<Config> = {}) {
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: INGEST, STAFF_KEYS: STAFF }),
    minReports: 50,
    rateLimitPerMinute: 1_000_000,
    ...over,
  };
  const store = openStore(':memory:');
  const models = openModelStore(':memory:');
  let client = 'client-1';
  const app = createApp({ config, store, models, now: () => NOW, clientKey: () => client });
  return { app, store, models, setClient: (c: string) => (client = c) };
}

const trigger = (over: Record<string, unknown> = {}) => ({
  schemaVersion: 1,
  cohortBucket: 'FT-UG-Y1',
  isoWeek: LAST_WEEK,
  riskBand: 'low',
  primaryFactor: 'peers',
  intervention: 'self_reflection',
  epsilon: 3,
  ...over,
});

const post = (app: ReturnType<typeof setup>['app'], body: unknown, key = INGEST) =>
  app.request('/v1/triggers', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

const get = (app: ReturnType<typeof setup>['app'], path: string, key = STAFF) =>
  app.request(path, { headers: { authorization: `Bearer ${key}` } });

describe('config', () => {
  it('refuses to start without keys, or with a key shared between roles', () => {
    expect(() => loadConfig({})).toThrow();
    expect(() => loadConfig({ INGEST_KEYS: 'a', STAFF_KEYS: 'a' })).toThrow();
  });
});

describe('ingestion', () => {
  it('accepts a valid batch', async () => {
    const { app } = setup();
    const res = await post(app, { triggers: [trigger(), trigger({ riskBand: 'elevated' })] });
    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ accepted: 2 });
  });

  it('requires the ingest key, and a staff key cannot ingest', async () => {
    const { app } = setup();
    expect((await post(app, { triggers: [trigger()] }, 'nope')).status).toBe(401);
    expect((await post(app, { triggers: [trigger()] }, STAFF)).status).toBe(401);
  });

  it('rejects unknown fields so identifiers cannot be smuggled in', async () => {
    const { app } = setup();
    const res = await post(app, { triggers: [trigger({ studentId: 'S123' })] });
    expect(res.status).toBe(422);
    expect((await res.json()).error).toContain('studentId');
  });

  it.each([
    [{ riskBand: 'catastrophic' }, 'riskBand'],
    [{ primaryFactor: null }, 'primaryFactor'],
    [{ intervention: 'expel' }, 'intervention'],
    [{ epsilon: 50 }, 'epsilon'],
    [{ cohortBucket: 'drop table;' }, 'cohortBucket'],
    [{ isoWeek: '2020-W01' }, 'isoWeek'],
    [{ isoWeek: isoWeek(addDays(NOW, 14)) }, 'isoWeek'],
    [{ schemaVersion: 2 }, 'schemaVersion'],
  ])('rejects invalid %j', async (over, field) => {
    const { app } = setup();
    const res = await post(app, { triggers: [trigger(over)] });
    expect(res.status).toBe(422);
    expect((await res.json()).error).toContain(field);
  });

  it('is all-or-nothing for a batch', async () => {
    const { app, store } = setup();
    const res = await post(app, { triggers: [trigger(), trigger({ riskBand: 'bad' })] });
    expect(res.status).toBe(422);
    expect(store.forCohortWeek('FT-UG-Y1', LAST_WEEK)).toHaveLength(0);
  });

  it('enforces batch size, body size and JSON shape', async () => {
    const { app } = setup();
    expect((await post(app, { triggers: Array(11).fill(trigger()) })).status).toBe(400);
    expect((await post(app, { triggers: [] })).status).toBe(400);
    expect((await post(app, [trigger()])).status).toBe(400);
    expect((await post(app, '{not json')).status).toBe(400);
    expect((await post(app, { triggers: [trigger({ pad: 'x'.repeat(10_000) })] })).status).toBe(413);
  });

  it('rate-limits per client without affecting others', async () => {
    const { app, setClient } = setup({ rateLimitPerMinute: 2 });
    expect((await post(app, { triggers: [trigger()] })).status).toBe(202);
    expect((await post(app, { triggers: [trigger()] })).status).toBe(202);
    expect((await post(app, { triggers: [trigger()] })).status).toBe(429);
    setClient('client-2');
    expect((await post(app, { triggers: [trigger()] })).status).toBe(202);
  });

  it('stores only the privatised fields', async () => {
    const { app, store } = setup();
    await post(app, { triggers: [trigger()] });
    expect(Object.keys(store.forCohortWeek('FT-UG-Y1', LAST_WEEK)[0]).sort()).toEqual(
      ['cohortBucket', 'epsilon', 'intervention', 'isoWeek', 'primaryFactor', 'riskBand', 'schemaVersion'].sort(),
    );
  });
});

describe('aggregates', () => {
  it('requires a staff key; the ingest key embedded in the app cannot read', async () => {
    const { app } = setup();
    const path = `/v1/cohorts/FT-UG-Y1/weeks/${LAST_WEEK}/summary`;
    expect((await get(app, path, INGEST)).status).toBe(401);
    expect((await app.request(path)).status).toBe(401);
    expect((await get(app, path)).status).toBe(200);
  });

  it('does not publish (or reveal the count of) small cohort-weeks', async () => {
    const { app } = setup();
    await post(app, { triggers: Array(10).fill(trigger()) });
    const body = await (await get(app, `/v1/cohorts/FT-UG-Y1/weeks/${LAST_WEEK}/summary`)).json();
    expect(body.published).toBe(false);
    expect(JSON.stringify(body)).not.toContain('"reports"');
  });

  it('recovers the true cohort distribution from randomised reports', async () => {
    const { app } = setup();
    const rng = mulberry32(7);
    // Ground truth: 70% low, 20% emerging, 10% elevated.
    const truth: RiskBand[] = Array.from({ length: 3000 }, (_, i) =>
      i < 2100 ? 'low' : i < 2700 ? 'emerging' : 'elevated',
    );
    const reports = truth.map((riskBand) =>
      privatiseTrigger(
        {
          cohortBucket: 'FT-UG-Y1',
          isoWeek: LAST_WEEK,
          riskBand,
          primaryFactor: (riskBand === 'low' ? null : 'deadlines') as RiskFactor | null,
          intervention: (riskBand === 'low' ? null : 'study_skills_prompt') as InterventionId | null,
        },
        3,
        rng,
      ),
    );
    for (let i = 0; i < reports.length; i += 10) {
      expect((await post(app, { triggers: reports.slice(i, i + 10) })).status).toBe(202);
    }
    const s = await (await get(app, `/v1/cohorts/FT-UG-Y1/weeks/${LAST_WEEK}/summary`)).json();
    expect(s.published).toBe(true);
    expect(s.reports).toBe(3000);
    const el = s.riskBand.elevated;
    expect(el.ci95[0]).toBeLessThanOrEqual(0.1);
    expect(el.ci95[1]).toBeGreaterThanOrEqual(0.1);
    expect(Math.abs(el.share - 0.1)).toBeLessThan(0.05);
    expect(Math.abs(s.riskBand.low.share - 0.7)).toBeLessThan(0.07);
    // Deadlines should stand out above the uniform background from low-risk students.
    expect(s.primaryFactor.deadlines.share).toBeGreaterThan(s.primaryFactor.peers.share + 0.1);
  });

  it('returns a trend with unpublished weeks marked, not skipped', async () => {
    const { app } = setup({ minReports: 5 });
    await post(app, { triggers: Array(6).fill(trigger({ riskBand: 'elevated' })) });
    const t = await (await get(app, '/v1/cohorts/FT-UG-Y1/trend?weeks=4')).json();
    expect(t.weeks).toHaveLength(4);
    expect(t.weeks.at(-1)).toMatchObject({ isoWeek: LAST_WEEK, published: true });
    expect(t.weeks[0].published).toBe(false);
  });
});

describe('rolling window', () => {
  it('maps ISO week labels back to Mondays, across year ends', () => {
    expect(isoWeekMonday('2026-W49').toISOString()).toBe('2026-11-30T00:00:00.000Z');
    expect(isoWeekMonday('2026-W53').toISOString()).toBe('2026-12-28T00:00:00.000Z');
    expect(windowWeeks('2027-W02', 4)).toEqual(['2027-W02', '2027-W01', '2026-W53', '2026-W52']);
  });

  it('pools four weeks: publishes when the pooled total meets the threshold', async () => {
    const { app } = setup({ minReports: 20, maxWeekAge: 4 });
    for (let k = 1; k <= 4; k++) {
      await post(app, { triggers: Array(8).fill(trigger({ isoWeek: isoWeek(addDays(NOW, -7 * k)) })) });
    }
    const single = await (await get(app, `/v1/cohorts/FT-UG-Y1/weeks/${LAST_WEEK}/summary`)).json();
    const pooled = await (await get(app, `/v1/cohorts/FT-UG-Y1/weeks/${LAST_WEEK}/summary?window=4`)).json();
    expect(single.published).toBe(false);
    expect(pooled).toMatchObject({ published: true, reports: 32, windowWeeks: 4 });
  });

  it('lists only cohorts that have met the threshold', async () => {
    const { app } = setup({ minReports: 5 });
    await post(app, { triggers: Array(6).fill(trigger()) });
    await post(app, { triggers: Array(2).fill(trigger({ cohortBucket: 'TINY' })) });
    const body = await (await get(app, '/v1/cohorts')).json();
    expect(body.cohorts).toEqual(['FT-UG-Y1']);
    expect((await get(app, '/v1/cohorts', INGEST)).status).toBe(401);
  });

  it('serves the dashboard with a strict CSP', async () => {
    const { app } = setup();
    const res = await app.request('/dashboard');
    expect(res.status).toBe(200);
    const csp = res.headers.get('content-security-policy')!;
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain('unsafe-inline');
    expect((await app.request('/dashboard/app.js')).headers.get('content-type')).toContain('javascript');
  });
});
