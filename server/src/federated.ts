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
  l2,
  maxPlausibleNorm,
} from '../../src/core/federated';
import { MODEL_DIM } from '../../src/core/risk';
import { DEFAULT_BUDGET, DELTA, eventCost, updateRatio, WINDOW_DAYS } from '../../src/core/ledger';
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
  const at = new Date(0).toISOString();
  const round2 = (x: number) => Math.round(x * 100) / 100;
  return {
    clipNorm: cfg.flClipNorm,
    noiseMultiplier: cfg.flNoiseMultiplier,
    // Same RDP accountant the phones run (src/core/ledger.ts), so staff and students see one number.
    epsilonPerUpdate: round2(eventCost({ kind: 'model_update', at, sensitivityOverSigma: updateRatio(cfg.flNoiseMultiplier) })),
    epsilonPerAudit:
      cfg.auditRounds > 0 ? round2(eventCost({ kind: 'fairness_audit', at, sensitivityOverSigma: cfg.auditNoiseRatio })) : null,
    delta: DELTA,
    budget: { epsilon: DEFAULT_BUDGET, windowDays: WINDOW_DAYS },
    note:
      (cfg.flMode === 'secure'
        ? 'Each device adds Gaussian noise before sending (local DP), and secure aggregation means the server only ever sees the sum of a round. '
        : 'Each device adds Gaussian noise before sending (local DP). ') +
      `ε is for one update on its own, from a Rényi DP accountant at δ = ${DELTA} (no credit taken for secure aggregation or the crowd). ` +
      `Each phone keeps its own ledger of everything it sends and stops sharing once ε over ${WINDOW_DAYS} days would pass its budget (default ${DEFAULT_BUDGET}).`,
  };
}
