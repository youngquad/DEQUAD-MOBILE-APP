/**
 * Federated learning service: validates noised updates, runs robust rounds,
 * and manages the human-approved promotion of candidate models.
 *
 * Governance rule: a round only ever produces a CANDIDATE. Apps keep using the
 * active model until an admin promotes the candidate, after reviewing it
 * (ideally against the fairness audit on trial data, which the server cannot
 * do itself because it never sees student data).
 */
import {
  aggregateRound,
  type RoundResult,
  EXAMPLE_BUCKET_VALUES,
  indicativeEpsilon,
  l2,
  maxPlausibleNorm,
} from '../../src/core/federated';
import { MODEL_DIM } from '../../src/core/risk';
import type { Config } from './config';
import type { ModelRecord, ModelStore } from './modelStore';

const KEYS = ['schemaVersion', 'modelVersion', 'delta', 'exampleBucket', 'clipNorm', 'noiseMultiplier'];

export type UpdateValidation =
  | { ok: true; delta: number[]; exampleBucket: number; modelVersion: number }
  | { ok: false; error: string; status: 409 | 422 };

export function validateUpdate(input: unknown, cfg: Config, activeVersion: number): UpdateValidation {
  if (typeof input !== 'object' || input === null || Array.isArray(input))
    return { ok: false, error: 'not an object', status: 422 };
  const o = input as Record<string, unknown>;
  const extra = Object.keys(o).filter((k) => !KEYS.includes(k));
  if (extra.length) return { ok: false, error: `unexpected field(s): ${extra.join(', ')}`, status: 422 };
  for (const k of KEYS) if (!(k in o)) return { ok: false, error: `missing field: ${k}`, status: 422 };
  if (o.schemaVersion !== 1) return { ok: false, error: 'unsupported schemaVersion', status: 422 };
  if (!Number.isInteger(o.modelVersion)) return { ok: false, error: 'invalid modelVersion', status: 422 };
  if (o.modelVersion !== activeVersion)
    return { ok: false, error: `stale modelVersion (active is ${activeVersion})`, status: 409 };
  // Clients may not choose weaker privacy than the server requires.
  if (o.clipNorm !== cfg.flClipNorm || o.noiseMultiplier !== cfg.flNoiseMultiplier)
    return { ok: false, error: 'DP parameters do not match server policy', status: 422 };
  if (!EXAMPLE_BUCKET_VALUES.includes(o.exampleBucket as number))
    return { ok: false, error: 'invalid exampleBucket', status: 422 };
  const d = o.delta;
  if (!Array.isArray(d) || d.length !== MODEL_DIM || !d.every((x) => typeof x === 'number' && Number.isFinite(x)))
    return { ok: false, error: `delta must be ${MODEL_DIM} finite numbers`, status: 422 };
  const bound = maxPlausibleNorm({ clipNorm: cfg.flClipNorm, noiseMultiplier: cfg.flNoiseMultiplier });
  if (l2(d as number[]) > bound) return { ok: false, error: 'delta norm implausibly large', status: 422 };
  return { ok: true, delta: d as number[], exampleBucket: o.exampleBucket as number, modelVersion: o.modelVersion };
}

export type RoundOutcome =
  | { ran: false; reason: string }
  | { ran: true; candidate: ModelRecord }
  | { ran: true; rejected: ModelRecord };

/** Run a round if enough updates are waiting and no candidate is awaiting review. */
export function maybeRunRound(store: ModelStore, cfg: Config): RoundOutcome {
  if (store.candidate()) return { ran: false, reason: 'a candidate is awaiting review' };
  const active = store.active();
  if (store.pendingCount(active.version) < cfg.roundSize) return { ran: false, reason: 'not enough updates yet' };

  const deltas = store.takeUpdates(active.version);
  const result = aggregateRound({ version: active.version, weights: active.weights }, deltas, {
    learningRate: cfg.flLearningRate,
    trim: cfg.flTrim,
    maxStepNorm: cfg.flMaxStepNorm,
    maxAbsWeight: 10,
  });
  return recordRoundResult(store, active, result);
}

/** Store a round's result: a candidate for admin review, or an auto-rejected record that is never served. */
export function recordRoundResult(store: ModelStore, active: ModelRecord, result: RoundResult, notePrefix = ''): RoundOutcome {
  const version = store.nextVersion();
  if (result.ok) {
    store.insertModel({
      version,
      weights: result.model.weights,
      status: 'candidate',
      parentVersion: active.version,
      clients: result.clients,
      stepNorm: result.stepNorm,
      note: notePrefix.trim() || null,
    });
    return { ran: true, candidate: store.get(version)! };
  }
  store.insertModel({
    version,
    weights: active.weights,
    status: 'rejected',
    parentVersion: active.version,
    clients: result.clients,
    stepNorm: result.stepNorm ?? null,
    note: `${notePrefix}Automatically rejected: ${result.reason}`,
  });
  return { ran: true, rejected: store.get(version)! };
}

export function privacySummary(cfg: Config) {
  return {
    clipNorm: cfg.flClipNorm,
    noiseMultiplier: cfg.flNoiseMultiplier,
    indicativeEpsilonPerUpdate: Math.round(indicativeEpsilon(cfg.flNoiseMultiplier) * 100) / 100,
    delta: 1e-5,
    note:
      cfg.flMode === 'secure'
        ? 'Each device adds Gaussian noise before sending (local DP), and secure aggregation means the server only ever sees the sum of a round, never one device\'s update. The ε shown is for a single update in isolation, using the classic Gaussian bound (only proven below ε = 1), so treat it as indicative and conservative.'
        : 'Each device adds Gaussian noise before sending (local DP). The ε shown uses the classic Gaussian bound, which is only proven below ε = 1, so treat it as indicative. Each device sends at most one update per model version. Stronger guarantees need secure aggregation or a privacy accountant across rounds.',
  };
}
