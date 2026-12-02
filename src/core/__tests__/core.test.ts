import { describe, expect, it } from 'vitest';
import { chooseIntervention, eligibleInterventions, recordOutcome, expectedSuccess } from '../bandit';
import { adverseDrift, initialBaseline, updateBaseline } from '../drift';
import { computeWeeklyFeatures } from '../features';
import { clientUpdate, clip, federatedAverage, l2 } from '../federated';
import { auditFairness } from '../fairness';
import { debiasCounts, mulberry32, privatiseTrigger, randomisedResponse, RISK_BANDS } from '../privacy';
import { DEFAULT_MODEL, riskBand } from '../risk';
import { isoWeek, weekStart } from '../time';
import { EMPTY_PERSONA, type WeeklyFeatures } from '../types';

const week = (over: Partial<WeeklyFeatures>): WeeklyFeatures => ({
  weekStart: '2026-10-05T00:00:00.000Z',
  submissionLeadHours: 30,
  collaboration: 6,
  helpSeekingContacts: 0,
  helpSeekingServices: 0,
  mood: 3.5,
  studyMinutes: 420,
  ...over,
});

describe('time', () => {
  it('computes Monday week starts and ISO weeks', () => {
    expect(weekStart('2026-12-02T15:00:00Z').toISOString()).toBe('2026-11-30T00:00:00.000Z');
    expect(isoWeek('2026-12-02T00:00:00Z')).toBe('2026-W49');
    expect(isoWeek('2027-01-01T00:00:00Z')).toBe('2026-W53');
  });
});

describe('features', () => {
  it('extracts micro-behavioural features and keeps missing data as null', () => {
    const f = computeWeeklyFeatures(
      [
        { kind: 'submission', at: '2026-10-09T05:00:00Z', deadline: '2026-10-09T17:00:00Z', moduleCode: 'A' },
        { kind: 'help_seeking', at: '2026-10-06T10:00:00Z', service: 'library' },
        { kind: 'help_seeking', at: '2026-10-07T10:00:00Z', service: 'wellbeing' },
        { kind: 'help_seeking', at: '2026-10-08T10:00:00Z', service: 'library' },
      ],
      new Date('2026-10-05T00:00:00Z'),
    );
    expect(f.submissionLeadHours).toBe(12);
    expect(f.helpSeekingContacts).toBe(3);
    expect(f.helpSeekingServices).toBe(2);
    expect(f.mood).toBeNull();
  });
});

describe('drift vs personal baseline', () => {
  it('learns a student’s own normal, so a consistently low-collaboration student is not flagged', () => {
    let b = initialBaseline(EMPTY_PERSONA);
    for (let i = 0; i < 8; i++) b = updateBaseline(b, week({ collaboration: 1 }));
    expect(adverseDrift(b, week({ collaboration: 1 }), EMPTY_PERSONA).collaboration).toBeLessThan(0.5);
  });

  it('flags a change from the student’s own normal', () => {
    let b = initialBaseline(EMPTY_PERSONA);
    for (let i = 0; i < 8; i++) b = updateBaseline(b, week({ collaboration: 8 }));
    expect(adverseDrift(b, week({ collaboration: 1 }), EMPTY_PERSONA).collaboration).toBeGreaterThan(2);
  });

  it('widens tolerance for declared personas', () => {
    const b = initialBaseline(EMPTY_PERSONA);
    const w = week({ submissionLeadHours: 2 });
    const plain = adverseDrift(b, w, EMPTY_PERSONA).submissionLeadHours!;
    const nd = adverseDrift(initialBaseline({ ...EMPTY_PERSONA, neurodivergent: true }), w, {
      ...EMPTY_PERSONA,
      neurodivergent: true,
    }).submissionLeadHours!;
    expect(nd).toBeLessThan(plain);
  });

  it('treats improvement as zero adverse drift', () => {
    const b = initialBaseline(EMPTY_PERSONA);
    expect(adverseDrift(b, week({ mood: 5 }), EMPTY_PERSONA).mood).toBe(0);
  });
});

describe('local differential privacy', () => {
  it('randomised response keeps the truth with the right probability', () => {
    const rng = mulberry32(1);
    const n = 20000;
    let kept = 0;
    for (let i = 0; i < n; i++) if (randomisedResponse('elevated', RISK_BANDS, 1, rng) === 'elevated') kept++;
    const expected = Math.E / (Math.E + 2);
    expect(kept / n).toBeCloseTo(expected, 1);
  });

  it('server can debias cohort counts without knowing any individual value', () => {
    const rng = mulberry32(2);
    const truth = [...Array(6000).fill('low'), ...Array(3000).fill('emerging'), ...Array(1000).fill('elevated')];
    const reports = truth.map((t) => randomisedResponse(t, RISK_BANDS, 1.5, rng));
    const est = debiasCounts(reports, RISK_BANDS, 1.5);
    expect(est.elevated).toBeGreaterThan(800);
    expect(est.elevated).toBeLessThan(1200);
    expect(est.low).toBeGreaterThan(5700);
  });

  it('trigger payload contains no identifiers or raw signals', () => {
    const t = privatiseTrigger(
      { cohortBucket: 'FT-UG-Y1', isoWeek: '2026-W49', riskBand: 'low', primaryFactor: null, intervention: null },
      3,
      mulberry32(3),
    );
    expect(Object.keys(t).sort()).toEqual(
      ['cohortBucket', 'epsilon', 'intervention', 'isoWeek', 'primaryFactor', 'riskBand', 'schemaVersion'].sort(),
    );
    expect(t.primaryFactor).not.toBeNull();
    expect(t.intervention).not.toBeNull();
  });
});

describe('federated learning', () => {
  it('clips gradients to the configured norm', () => {
    expect(l2(clip([3, 4], 1))).toBeCloseTo(1);
    expect(clip([0.3, 0.4], 1)).toEqual([0.3, 0.4]);
  });

  it('buckets example counts and refuses to aggregate too few clients', () => {
    const rng = mulberry32(4);
    const ex = Array.from({ length: 5 }, () => ({ x: [1, 2, 0, 0, 1, 0, 1], y: 1 as const }));
    const u = clientUpdate(DEFAULT_MODEL, ex, rng)!;
    expect(u.exampleBucket).toBe(8);
    expect(federatedAverage(DEFAULT_MODEL, [u])).toBe(DEFAULT_MODEL);
  });

  it('moves the shared model towards the data when many clients contribute', () => {
    const rng = mulberry32(5);
    // Every device sees: high mood drift → struggling.
    const updates = Array.from({ length: 400 }, () =>
      clientUpdate(DEFAULT_MODEL, [{ x: [1, 0, 0, 0, 3, 0, 0], y: 1 }], rng)!,
    );
    const next = federatedAverage(DEFAULT_MODEL, updates);
    expect(next.version).toBe(2);
    expect(next.weights[4]).toBeGreaterThan(DEFAULT_MODEL.weights[4]);
  });
});

describe('next best action bandit', () => {
  const ctx = { riskBand: 'emerging' as const, primaryFactor: 'peers' as const, persona: EMPTY_PERSONA };
  const now = new Date('2026-12-02T00:00:00Z');

  it('does nothing when risk is low', () => {
    expect(
      chooseIntervention({}, { ...ctx, riskBand: 'low' }, { allowTutorContact: true, lastOffered: {}, now }, mulberry32(1)),
    ).toBeNull();
  });

  it('only allows tutor contact with consent and elevated risk', () => {
    expect(eligibleInterventions(ctx, { allowTutorContact: true, lastOffered: {}, now })).not.toContain('tutor_checkin');
    expect(
      eligibleInterventions({ ...ctx, riskBand: 'elevated' }, { allowTutorContact: false, lastOffered: {}, now }),
    ).not.toContain('tutor_checkin');
    expect(
      eligibleInterventions({ ...ctx, riskBand: 'elevated' }, { allowTutorContact: true, lastOffered: {}, now }),
    ).toContain('tutor_checkin');
  });

  it('respects cool-downs', () => {
    const lastOffered = { self_reflection: '2026-12-01T00:00:00Z' };
    expect(eligibleInterventions(ctx, { allowTutorContact: false, lastOffered, now })).not.toContain('self_reflection');
  });

  it('learns which intervention re-engages this kind of student', () => {
    const rng = mulberry32(9);
    let state = {};
    const trueRate: Record<string, number> = {
      peer_mentor_match: 0.2,
      study_skills_prompt: 0.7,
      service_signpost: 0.3,
      self_reflection: 0.25,
    };
    for (let i = 0; i < 400; i++) {
      const id = chooseIntervention(state, ctx, { allowTutorContact: false, lastOffered: {}, now }, rng)!;
      state = recordOutcome(state, ctx, id, rng() < trueRate[id]);
    }
    expect(expectedSuccess(state, ctx, 'study_skills_prompt')).toBeGreaterThan(0.6);
    const picks = Array.from({ length: 200 }, () =>
      chooseIntervention(state, ctx, { allowTutorContact: false, lastOffered: {}, now }, rng),
    );
    expect(picks.filter((p) => p === 'study_skills_prompt').length).toBeGreaterThan(150);
  });
});

describe('fairness audit', () => {
  it('detects a group that is over-flagged when not at risk', () => {
    const recs = [
      ...Array.from({ length: 200 }, (_, i) => ({ groups: [], flagged: i < 10, atRisk: false })),
      ...Array.from({ length: 50 }, (_, i) => ({ groups: ['commuter'], flagged: i < 20, atRisk: false })),
      ...Array.from({ length: 40 }, () => ({ groups: [], flagged: true, atRisk: true })),
    ];
    const r = auditFairness(recs);
    expect(r.passed).toBe(false);
    expect(r.groups.find((g) => g.group === 'commuter')!.status).toBe('over_flagged');
  });

  it('suppresses metrics for small groups', () => {
    const r = auditFairness([{ groups: ['tiny'], flagged: true, atRisk: false }]);
    expect(r.groups[0].status).toBe('insufficient_data');
    expect(r.groups[0].falsePositiveRate).toBeNull();
  });
});

describe('risk bands', () => {
  it('maps probabilities to bands', () => {
    expect(riskBand(0.1)).toBe('low');
    expect(riskBand(0.4)).toBe('emerging');
    expect(riskBand(0.7)).toBe('elevated');
  });
});

describe('robust round aggregation', () => {
  it('trimmed mean ignores a minority of extreme values', async () => {
    const { trimmedMean } = await import('../federated');
    const honest = Array.from({ length: 18 }, () => [1, -1]);
    const poisoned = [[1000, 1000], [-1000, -1000]];
    expect(trimmedMean([...honest, ...poisoned], 0.1)).toEqual([1, -1]);
  });

  it('produces a candidate one version ahead, and refuses oversized steps', async () => {
    const { aggregateRound, DEFAULT_ROUND } = await import('../federated');
    const small = Array.from({ length: 50 }, () => [0.1, 0, 0, 0, -0.2, 0, 0]);
    const ok = aggregateRound(DEFAULT_MODEL, small);
    expect(ok.ok && ok.model.version).toBe(2);
    expect(ok.ok && ok.model.weights[4]).toBeCloseTo(DEFAULT_MODEL.weights[4] + 0.1);
    const huge = Array.from({ length: 50 }, () => [5, 5, 5, 5, 5, 5, 5]);
    const bad = aggregateRound(DEFAULT_MODEL, huge, DEFAULT_ROUND);
    expect(bad.ok).toBe(false);
  });

  it('validates models received from the server', async () => {
    const { isValidModel } = await import('../federated');
    expect(isValidModel(DEFAULT_MODEL)).toBe(true);
    expect(isValidModel({ version: 2, weights: [1, 2] })).toBe(false);
    expect(isValidModel({ version: 2, weights: [0, 0, 0, 0, 0, 0, Infinity] })).toBe(false);
    expect(isValidModel({ version: 0, weights: DEFAULT_MODEL.weights })).toBe(false);
  });

  it('honest updates fit inside the plausibility bound', async () => {
    const { clientUpdate, maxPlausibleNorm, l2, DEFAULT_DP } = await import('../federated');
    const rng = mulberry32(11);
    const bound = maxPlausibleNorm(DEFAULT_DP);
    for (let i = 0; i < 2000; i++) {
      const u = clientUpdate(DEFAULT_MODEL, [{ x: [1, 4, 4, 4, 4, 4, 4], y: 0 }], rng)!;
      expect(l2(u.delta)).toBeLessThan(bound);
    }
  });
});
