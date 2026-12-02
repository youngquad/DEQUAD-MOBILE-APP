/**
 * Personal-baseline drift detection.
 *
 * Key fairness design choice: a student is compared to THEIR OWN history, not
 * to the cohort average. A commuter who never attends evening study groups,
 * or a neurodivergent student who habitually submits close to the deadline,
 * is not "at risk" because of that pattern. What matters is a *change* from
 * their own normal.
 *
 * Population priors are used only to bootstrap the first few weeks, and are
 * widened for declared personas whose patterns legitimately vary more.
 */
import type { FeatureKey, PersonaContext, WeeklyFeatures } from './types';

/** Features that feed the risk model, and which direction counts as adverse. */
export const RISK_FEATURES = {
  submissionLeadHours: -1, // submitting later than usual
  collaboration: -1, // withdrawing from peers
  helpSeekingServices: +1, // bouncing between services (fragmented help-seeking)
  mood: -1, // lower self-reported mood
  studyMinutes: -1, // less self-study
} as const satisfies Partial<Record<FeatureKey, 1 | -1>>;

export type RiskFeature = keyof typeof RISK_FEATURES;
export const RISK_FEATURE_KEYS = Object.keys(RISK_FEATURES) as RiskFeature[];

interface Prior {
  mean: number;
  sd: number;
  /** Minimum sd, so tiny-variance students don't get huge z-scores. */
  sdFloor: number;
}

/** Cold-start population priors. Replace with partner-institution data. */
const POPULATION_PRIORS: Record<RiskFeature, Prior> = {
  submissionLeadHours: { mean: 30, sd: 24, sdFloor: 6 },
  collaboration: { mean: 6, sd: 4, sdFloor: 1.5 },
  helpSeekingServices: { mean: 0.5, sd: 0.7, sdFloor: 0.5 },
  mood: { mean: 3.4, sd: 0.8, sdFloor: 0.4 },
  studyMinutes: { mean: 420, sd: 220, sdFloor: 60 },
};

/**
 * How much wider "normal" is for declared personas. These widen tolerance so
 * that legitimately different patterns are not mistaken for risk.
 */
export function personaTolerance(p: PersonaContext): Record<RiskFeature, number> {
  const t: Record<RiskFeature, number> = {
    submissionLeadHours: 1,
    collaboration: 1,
    helpSeekingServices: 1,
    mood: 1,
    studyMinutes: 1,
  };
  if (p.commuter) {
    t.collaboration *= 1.5;
    t.studyMinutes *= 1.2;
  }
  if (p.partTimeOrCarer) {
    t.studyMinutes *= 1.5;
    t.submissionLeadHours *= 1.4;
  }
  if (p.neurodivergent) {
    t.submissionLeadHours *= 1.5;
    t.collaboration *= 1.3;
  }
  if (p.firstGeneration) {
    // First-generation students often seek help from several services while
    // learning how the university works – that's healthy, not fragmentation.
    t.helpSeekingServices *= 1.5;
  }
  return t;
}

export interface FeatureBaseline {
  mean: number;
  variance: number;
  /** Effective number of observations (includes prior pseudo-weeks). */
  weight: number;
}

export type Baseline = Record<RiskFeature, FeatureBaseline>;

const PRIOR_WEIGHT = 2; // pseudo-weeks of population prior
const MAX_WEIGHT = 8; // EWMA horizon: adapts to gradual, healthy change

export function initialBaseline(persona: PersonaContext): Baseline {
  const tol = personaTolerance(persona);
  const b = {} as Baseline;
  for (const k of RISK_FEATURE_KEYS) {
    const pr = POPULATION_PRIORS[k];
    const sd = pr.sd * tol[k];
    b[k] = { mean: pr.mean, variance: sd * sd, weight: PRIOR_WEIGHT };
  }
  return b;
}

/** Incorporate one week into the baseline (EWMA with growing-then-fixed window). */
export function updateBaseline(b: Baseline, w: WeeklyFeatures): Baseline {
  const next = { ...b };
  for (const k of RISK_FEATURE_KEYS) {
    const x = w[k];
    if (x === null) continue; // missing data does not move the baseline
    const cur = b[k];
    const weight = Math.min(cur.weight + 1, MAX_WEIGHT);
    const alpha = 1 / weight;
    const diff = x - cur.mean;
    const mean = cur.mean + alpha * diff;
    const variance = (1 - alpha) * (cur.variance + alpha * diff * diff);
    next[k] = { mean, variance, weight };
  }
  return next;
}

export type DriftScores = Record<RiskFeature, number | null>;

/**
 * Adverse z-score per feature: how far this week moved in the *harmful*
 * direction relative to the student's own baseline. 0 = no adverse change.
 * Clamped to [0, 4]. `null` when the feature was not observed.
 */
export function adverseDrift(b: Baseline, w: WeeklyFeatures, persona: PersonaContext): DriftScores {
  const tol = personaTolerance(persona);
  const out = {} as DriftScores;
  for (const k of RISK_FEATURE_KEYS) {
    const x = w[k];
    if (x === null) {
      out[k] = null;
      continue;
    }
    const floor = POPULATION_PRIORS[k].sdFloor * tol[k];
    // EWMA variance is biased low over short windows; correct it (Bessel-style).
    const n = b[k].weight;
    const sd = Math.max(Math.sqrt((b[k].variance * n) / Math.max(1, n - 1)), floor);
    const z = ((x - b[k].mean) / sd) * RISK_FEATURES[k];
    out[k] = Math.min(4, Math.max(0, z));
  }
  return out;
}

/** Run the full series: returns the drift for each week computed against the baseline *before* that week. */
export function driftSeries(
  weeks: WeeklyFeatures[],
  persona: PersonaContext,
): { drifts: DriftScores[]; baseline: Baseline } {
  let baseline = initialBaseline(persona);
  const drifts: DriftScores[] = [];
  for (const w of weeks) {
    drifts.push(adverseDrift(baseline, w, persona));
    baseline = updateBaseline(baseline, w);
  }
  return { drifts, baseline };
}
