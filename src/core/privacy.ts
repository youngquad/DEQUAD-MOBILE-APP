/**
 * Local differential privacy for everything that leaves the device.
 *
 * Each categorical field of a NudgeTrigger goes through k-ary randomised
 * response. The server can still estimate accurate *cohort-level* counts
 * (see `debiasCounts`) but cannot be sure of any single student's value.
 * The total budget ε is split evenly across fields (sequential composition).
 */
import type { InterventionId, NudgeTrigger, RiskBand, RiskFactor } from './types';

export type Rng = () => number;

/** Small seeded PRNG for reproducible tests and simulations. */
export function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Standard normal via Box–Muller. */
export function gaussian(rng: Rng): number {
  let u = 0;
  while (u === 0) u = rng();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * rng());
}

/** Probability of reporting the true value under k-ary randomised response. */
export function keepProbability(epsilon: number, k: number): number {
  const e = Math.exp(epsilon);
  return e / (e + k - 1);
}

export function randomisedResponse<T>(value: T, domain: readonly T[], epsilon: number, rng: Rng): T {
  const k = domain.length;
  if (rng() < keepProbability(epsilon, k)) return value;
  const others = domain.filter((d) => d !== value);
  return others[Math.floor(rng() * others.length)];
}

/**
 * Unbiased estimate of true category counts from randomised reports.
 * n̂_v = (c_v − N·q) / (p − q), where p = keep prob, q = (1−p)/(k−1).
 */
export function debiasCounts<T extends string>(
  reports: T[],
  domain: readonly T[],
  epsilon: number,
): Record<T, number> {
  const k = domain.length;
  const p = keepProbability(epsilon, k);
  const q = (1 - p) / (k - 1);
  const N = reports.length;
  const out = {} as Record<T, number>;
  for (const v of domain) {
    const c = reports.filter((r) => r === v).length;
    out[v] = (c - N * q) / (p - q);
  }
  return out;
}

export const RISK_BANDS: readonly RiskBand[] = ['low', 'emerging', 'elevated'];
export const FACTORS: readonly RiskFactor[] = [
  'deadlines',
  'peers',
  'support_access',
  'wellbeing',
  'study_time',
];
export const INTERVENTIONS: readonly InterventionId[] = [
  'peer_mentor_match',
  'study_skills_prompt',
  'service_signpost',
  'self_reflection',
  'tutor_checkin',
];

export interface TriggerInput {
  cohortBucket: string;
  isoWeek: string;
  riskBand: RiskBand;
  primaryFactor: RiskFactor | null;
  intervention: InterventionId | null;
}

const pick = <T>(xs: readonly T[], rng: Rng): T => xs[Math.floor(rng() * xs.length)];

/** Build the privatised trigger. This is the only per-student payload ever sent. */
export function privatiseTrigger(input: TriggerInput, epsilon: number, rng: Rng): NudgeTrigger {
  const perField = epsilon / 3;
  return {
    schemaVersion: 1,
    cohortBucket: input.cohortBucket,
    isoWeek: input.isoWeek,
    riskBand: randomisedResponse(input.riskBand, RISK_BANDS, perField, rng),
    // A null field is replaced by a uniform random value, so "nothing to report"
    // is indistinguishable from a real report. Triggers are sent every week for
    // consenting students for the same reason: sending itself carries no signal.
    primaryFactor: randomisedResponse(input.primaryFactor ?? pick(FACTORS, rng), FACTORS, perField, rng),
    intervention: randomisedResponse(input.intervention ?? pick(INTERVENTIONS, rng), INTERVENTIONS, perField, rng),
    epsilon,
  };
}
