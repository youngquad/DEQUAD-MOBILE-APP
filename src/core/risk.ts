/**
 * On-device risk model: logistic regression over adverse drift scores.
 *
 * Deliberately simple and interpretable so that (a) the student can be shown
 * exactly why something was flagged, and (b) federated updates are cheap and
 * easy to clip and noise. Weights start from hand-set priors and are refined
 * by federated averaging (see federated.ts).
 */
import { RISK_FEATURE_KEYS, type DriftScores, type RiskFeature } from './drift';
import type { RiskBand, RiskFactor } from './types';

/** Model input layout: [bias, ...RISK_FEATURE_KEYS, persistence]. */
export const MODEL_DIM = 1 + RISK_FEATURE_KEYS.length + 1;

export interface RiskModel {
  version: number;
  weights: number[];
}

export const DEFAULT_MODEL: RiskModel = {
  version: 1,
  //        bias  lead  collab  services  mood  study  persistence
  weights: [-3.0, 0.7, 0.55, 0.35, 0.8, 0.45, 0.6],
};

/** Weeks in a row with meaningful adverse drift (sum of z ≥ threshold). */
export function persistence(drifts: DriftScores[], threshold = 2): number {
  let n = 0;
  for (let i = drifts.length - 1; i >= 0; i--) {
    if (totalDrift(drifts[i]) >= threshold) n++;
    else break;
  }
  return Math.min(n, 4);
}

export function totalDrift(d: DriftScores): number {
  return RISK_FEATURE_KEYS.reduce((s, k) => s + (d[k] ?? 0), 0);
}

export function toInput(d: DriftScores, persist: number): number[] {
  return [1, ...RISK_FEATURE_KEYS.map((k) => d[k] ?? 0), persist];
}

export const sigmoid = (z: number) => 1 / (1 + Math.exp(-z));

export function predict(model: RiskModel, x: number[]): number {
  let z = 0;
  for (let i = 0; i < x.length; i++) z += model.weights[i] * x[i];
  return sigmoid(z);
}

export function riskBand(p: number): RiskBand {
  if (p >= 0.6) return 'elevated';
  if (p >= 0.35) return 'emerging';
  return 'low';
}

export interface Explanation {
  feature: RiskFeature | 'persistence';
  contribution: number;
}

/** Per-feature contribution to the logit, largest first. Shown to the student. */
export function explain(model: RiskModel, x: number[]): Explanation[] {
  const names: Explanation['feature'][] = [...RISK_FEATURE_KEYS, 'persistence'];
  return names
    .map((feature, i) => ({ feature, contribution: model.weights[i + 1] * x[i + 1] }))
    .filter((e) => e.contribution > 0.05)
    .sort((a, b) => b.contribution - a.contribution);
}

const FACTOR_CATEGORY: Record<RiskFeature, RiskFactor> = {
  submissionLeadHours: 'deadlines',
  collaboration: 'peers',
  helpSeekingServices: 'support_access',
  mood: 'wellbeing',
  studyMinutes: 'study_time',
};

export function primaryFactor(ex: Explanation[]): RiskFactor | null {
  const top = ex.find((e) => e.feature !== 'persistence');
  return top ? FACTOR_CATEGORY[top.feature as RiskFeature] : null;
}
