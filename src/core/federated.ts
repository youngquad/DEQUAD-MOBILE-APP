/**
 * Federated learning client (and a reference server-side aggregator used in
 * tests and simulation).
 *
 * Each device computes a gradient of the logistic loss on its OWN labelled
 * weeks, clips it to a maximum L2 norm and adds Gaussian noise (DP-FedAvg
 * style). Only that noised vector leaves the device. Raw features and labels
 * never do.
 *
 * Labels come from the student's own later self-report (an explicit
 * "I'm finding things hard" check-in in the following weeks), so the model
 * learns from what students say, not from surveillance.
 */
import { gaussian, type Rng } from './privacy';
import { MODEL_DIM, predict, type RiskModel } from './risk';
import type { FederatedUpdate } from './types';

export interface LabelledExample {
  x: number[];
  y: 0 | 1;
}

export interface DpConfig {
  clipNorm: number;
  /** Noise std = noiseMultiplier × clipNorm. */
  noiseMultiplier: number;
}

export const DEFAULT_DP: DpConfig = { clipNorm: 1.0, noiseMultiplier: 1.0 };

const EXAMPLE_BUCKETS = [1, 4, 8, 16, 32];

export function l2(v: number[]): number {
  return Math.sqrt(v.reduce((s, x) => s + x * x, 0));
}

export function clip(v: number[], maxNorm: number): number[] {
  const n = l2(v);
  return n <= maxNorm ? v.slice() : v.map((x) => (x * maxNorm) / n);
}

/** Mean gradient of the logistic loss over local examples (descent direction = −gradient). */
export function localGradient(model: RiskModel, examples: LabelledExample[]): number[] {
  const g = new Array<number>(MODEL_DIM).fill(0);
  for (const { x, y } of examples) {
    const err = predict(model, x) - y;
    for (let i = 0; i < MODEL_DIM; i++) g[i] += err * x[i];
  }
  return g.map((v) => v / Math.max(1, examples.length));
}

/** Produce the privatised update for upload. Returns null if there is nothing to learn from. */
export function clientUpdate(
  model: RiskModel,
  examples: LabelledExample[],
  rng: Rng,
  dp: DpConfig = DEFAULT_DP,
): FederatedUpdate | null {
  if (examples.length === 0) return null;
  const clipped = clip(localGradient(model, examples), dp.clipNorm);
  const sigma = dp.noiseMultiplier * dp.clipNorm;
  const delta = clipped.map((v) => v + sigma * gaussian(rng));
  const exampleBucket = EXAMPLE_BUCKETS.find((b) => examples.length <= b) ?? EXAMPLE_BUCKETS.at(-1)!;
  return {
    schemaVersion: 1,
    modelVersion: model.version,
    delta,
    exampleBucket,
    clipNorm: dp.clipNorm,
    noiseMultiplier: dp.noiseMultiplier,
  };
}

/**
 * Reference server aggregation (FedAvg). Updates for a stale model version are
 * dropped. Averaging over many devices cancels most of the per-device noise.
 */
export function federatedAverage(
  model: RiskModel,
  updates: FederatedUpdate[],
  learningRate = 0.5,
  minClients = 20,
): RiskModel {
  const fresh = updates.filter((u) => u.modelVersion === model.version);
  // Too few clients means the noise is not averaged out *and* individuals are
  // easier to single out – skip the round rather than learn from it.
  if (fresh.length < minClients) return model;
  const avg = new Array<number>(MODEL_DIM).fill(0);
  for (const u of fresh) for (let i = 0; i < MODEL_DIM; i++) avg[i] += u.delta[i] / fresh.length;
  return {
    version: model.version + 1,
    weights: model.weights.map((w, i) => w - learningRate * avg[i]),
  };
}

// ---------------------------------------------------------------------------
// Server-side round aggregation (used by server/src/federated.ts)
// ---------------------------------------------------------------------------

export const EXAMPLE_BUCKET_VALUES: readonly number[] = EXAMPLE_BUCKETS;

/**
 * Largest L2 norm an honest update can plausibly have: the clipped gradient
 * (≤ clipNorm) plus Gaussian noise, whose norm concentrates around σ√d.
 * Anything far beyond this was not produced by an honest client.
 */
export function maxPlausibleNorm(dp: DpConfig, dim = MODEL_DIM): number {
  const sigma = dp.noiseMultiplier * dp.clipNorm;
  return dp.clipNorm + sigma * (Math.sqrt(dim) + 4);
}

/**
 * Coordinate-wise trimmed mean: drop the top and bottom `trim` fraction of
 * each coordinate before averaging. Robust to a minority of poisoned updates,
 * and (because honest noise is symmetric) still close to unbiased.
 */
export function trimmedMean(vectors: number[][], trim = 0.1): number[] {
  if (vectors.length === 0) throw new Error('no vectors');
  const dim = vectors[0].length;
  const k = Math.floor(vectors.length * trim);
  const out = new Array<number>(dim);
  for (let i = 0; i < dim; i++) {
    const col = vectors.map((v) => v[i]).sort((a, b) => a - b);
    const kept = col.slice(k, col.length - k);
    out[i] = kept.reduce((a, b) => a + b, 0) / kept.length;
  }
  return out;
}

export interface RoundOptions {
  learningRate: number;
  trim: number;
  /** Refuse a candidate whose weights moved further than this (L2) in one round. */
  maxStepNorm: number;
  /** Refuse a candidate with any weight outside ±maxAbsWeight. */
  maxAbsWeight: number;
}

export const DEFAULT_ROUND: RoundOptions = { learningRate: 0.5, trim: 0.1, maxStepNorm: 1.0, maxAbsWeight: 10 };

export type RoundResult =
  | { ok: true; model: RiskModel; stepNorm: number; clients: number }
  | { ok: false; reason: string; stepNorm?: number; clients: number };

/** One round of robust federated averaging. Produces a *candidate*; promotion is a separate, human step. */
export function aggregateRound(model: RiskModel, deltas: number[][], opts: RoundOptions = DEFAULT_ROUND): RoundResult {
  const clients = deltas.length;
  if (clients === 0) return { ok: false, reason: 'no updates', clients };
  return applyMeanUpdate(model, trimmedMean(deltas, opts.trim), clients, opts);
}

/**
 * Apply an already-averaged update with the same safety checks. Used directly
 * by secure aggregation, where the server only ever sees the mean.
 */
export function applyMeanUpdate(model: RiskModel, mean: number[], clients: number, opts: RoundOptions = DEFAULT_ROUND): RoundResult {
  if (clients === 0) return { ok: false, reason: 'no updates', clients };
  const step = mean.map((g) => -opts.learningRate * g);
  const stepNorm = l2(step);
  const weights = model.weights.map((w, i) => w + step[i]);
  if (!weights.every(Number.isFinite)) return { ok: false, reason: 'non-finite weights', stepNorm, clients };
  if (stepNorm > opts.maxStepNorm)
    return { ok: false, reason: `step norm ${stepNorm.toFixed(3)} exceeds limit ${opts.maxStepNorm}`, stepNorm, clients };
  if (weights.some((w) => Math.abs(w) > opts.maxAbsWeight))
    return { ok: false, reason: `a weight exceeds ±${opts.maxAbsWeight}`, stepNorm, clients };
  return { ok: true, model: { version: model.version + 1, weights }, stepNorm, clients };
}

/**
 * Accept a DP policy from the server only if it is at least as private as the
 * app's built-in default: a compromised server must not be able to weaken it.
 */
export function safeDpPolicy(p: unknown): DpConfig {
  const d = p as Partial<DpConfig> | null;
  if (
    d &&
    typeof d.clipNorm === 'number' &&
    typeof d.noiseMultiplier === 'number' &&
    d.clipNorm > 0 &&
    d.clipNorm <= DEFAULT_DP.clipNorm &&
    d.noiseMultiplier >= DEFAULT_DP.noiseMultiplier &&
    d.noiseMultiplier <= 20
  ) {
    return { clipNorm: d.clipNorm, noiseMultiplier: d.noiseMultiplier };
  }
  return DEFAULT_DP;
}

/** Validate a model received from the server before the app uses it. */
export function isValidModel(m: unknown): m is RiskModel {
  if (typeof m !== 'object' || m === null) return false;
  const { version, weights } = m as RiskModel;
  return (
    Number.isInteger(version) &&
    version >= 1 &&
    Array.isArray(weights) &&
    weights.length === MODEL_DIM &&
    weights.every((w) => typeof w === 'number' && Number.isFinite(w) && Math.abs(w) <= DEFAULT_ROUND.maxAbsWeight)
  );
}

/**
 * Indicative per-update local privacy of the Gaussian mechanism
 * (classic bound ε = √(2 ln(1.25/δ)) / z). The classic bound is only proven
 * for ε < 1, so above that treat this as a rough guide, not a guarantee.
 */
export function indicativeEpsilon(noiseMultiplier: number, delta = 1e-5): number {
  return Math.sqrt(2 * Math.log(1.25 / delta)) / noiseMultiplier;
}
