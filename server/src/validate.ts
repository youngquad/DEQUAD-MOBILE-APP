/**
 * Strict validation of incoming triggers.
 *
 * Unknown keys are REJECTED, not stripped: a client (or a modified client)
 * must not be able to smuggle identifiers or raw data into storage.
 */
import { FACTORS, INTERVENTIONS, RISK_BANDS } from '../../src/core/privacy';
import { addDays, isoWeek } from '../../src/core/time';
import type { NudgeTrigger } from '../../src/core/types';
import type { Config } from './config';

const KEYS = ['schemaVersion', 'cohortBucket', 'isoWeek', 'riskBand', 'primaryFactor', 'intervention', 'epsilon'];
const COHORT_RE = /^[A-Z0-9][A-Z0-9-]{0,23}$/;
const WEEK_RE = /^\d{4}-W\d{2}$/;

export type ValidationResult = { ok: true; trigger: NudgeTrigger } | { ok: false; error: string };

/** ISO weeks a trigger may legitimately refer to: last completed weeks, not the future. */
export function acceptableWeeks(now: Date, maxAge: number): Set<string> {
  const weeks = new Set<string>();
  for (let k = 0; k <= maxAge; k++) weeks.add(isoWeek(addDays(now, -7 * k)));
  return weeks;
}

export function validateTrigger(input: unknown, cfg: Config, now: Date): ValidationResult {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return { ok: false, error: 'not an object' };
  const o = input as Record<string, unknown>;
  const extra = Object.keys(o).filter((k) => !KEYS.includes(k));
  if (extra.length) return { ok: false, error: `unexpected field(s): ${extra.join(', ')}` };
  for (const k of KEYS) if (!(k in o)) return { ok: false, error: `missing field: ${k}` };

  if (o.schemaVersion !== 1) return { ok: false, error: 'unsupported schemaVersion' };
  if (typeof o.cohortBucket !== 'string' || !COHORT_RE.test(o.cohortBucket))
    return { ok: false, error: 'invalid cohortBucket' };
  if (cfg.allowedCohorts.length && !cfg.allowedCohorts.includes(o.cohortBucket))
    return { ok: false, error: 'unknown cohortBucket' };
  if (typeof o.isoWeek !== 'string' || !WEEK_RE.test(o.isoWeek)) return { ok: false, error: 'invalid isoWeek' };
  if (!acceptableWeeks(now, cfg.maxWeekAge).has(o.isoWeek)) return { ok: false, error: 'isoWeek out of range' };
  if (!RISK_BANDS.includes(o.riskBand as never)) return { ok: false, error: 'invalid riskBand' };
  if (!FACTORS.includes(o.primaryFactor as never)) return { ok: false, error: 'invalid primaryFactor' };
  if (!INTERVENTIONS.includes(o.intervention as never)) return { ok: false, error: 'invalid intervention' };
  if (typeof o.epsilon !== 'number' || !cfg.allowedEpsilons.includes(o.epsilon))
    return { ok: false, error: 'epsilon not accepted' };

  return { ok: true, trigger: o as unknown as NudgeTrigger };
}
