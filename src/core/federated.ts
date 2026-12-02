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
