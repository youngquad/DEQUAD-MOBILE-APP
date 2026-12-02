/**
 * Federated fairness audit with distributed differential privacy.
 *
 * Before staff release a candidate model, phones score it, and the current
 * model, on their own labelled weeks. Each phone turns that into a small
 * vector of counts per student group, and the counts are summed with secure
 * aggregation. Staff see, per group, how often each model flags students who
 * weren't struggling (false-positive rate) and catches those who were
 * (true-positive rate). No phone's data, scores or group membership leave it
 * on their own.
 *
 * Privacy, in two layers:
 *  - Secure aggregation: the server only sees the sum.
 *  - Distributed DP: each phone adds Gaussian noise to its vector, sized so
 *    that the noise from the honest phones alone (those guaranteed to be in
 *    the unmasked sum) has standard deviation σ = Δ / ratio. The released
 *    sum is then (ε, δ)-DP for every participant, with Δ covering any change
 *    to a student's data AND group membership. The cost goes in the phone's
 *    privacy ledger.
 */
import { predict, riskBand, type RiskModel } from './risk';
import type { LabelledExample } from './federated';
import type { PersonaContext } from './types';

export const AUDIT_GROUPS = ['all_students', 'commuter', 'partTimeOrCarer', 'neurodivergent', 'firstGeneration'] as const;
export type AuditGroup = (typeof AUDIT_GROUPS)[number];
export const AUDIT_MODELS = ['active', 'candidate'] as const;
const METRICS = ['neg', 'pos', 'fp', 'tp'] as const;
/** Examples per phone (most recent). Counts are divided by this, so each block's entries lie in [0, 1]. */
export const AUDIT_K = 8;
export const AUDIT_DIM = AUDIT_GROUPS.length * AUDIT_MODELS.length * METRICS.length;

/**
 * L2 sensitivity of one phone's vector under replacement (any change to its data and groups).
 * Per model per group block: neg + pos ≤ 1, fp ≤ neg, tp ≤ pos, so the block's norm ≤ √2. A phone fills at most
 * 2 models × 5 groups of blocks: norm ≤ 2√5. Two such vectors differ by at most twice that.
 */
export const AUDIT_SENSITIVITY = 4 * Math.sqrt(AUDIT_GROUPS.length);
/**
 * Audit inputs are multiplied by this before fixed-point encoding, so that the
 * per-phone noise stays far inside the encoder's ±CLAMP range (secagg/encoding.ts).
 */
export const AUDIT_SCALE = 1 / 16;
/** Phones refuse to add less noise than this (Δ/σ ≤ 1, about ε ≈ 5.2 at δ = 1e-6 per audit on its own). */
export const MAX_AUDIT_RATIO = 1;

const at = (g: number, m: number, k: number) => (g * AUDIT_MODELS.length + m) * METRICS.length + k;

/** "Flagged" means the model would show the student anything but the low band. */
const flagged = (model: RiskModel, x: number[]) => riskBand(predict(model, x)) !== 'low';

export function groupsOf(p: PersonaContext): AuditGroup[] {
  return AUDIT_GROUPS.filter((g) => g === 'all_students' || p[g as keyof PersonaContext]);
}

/** This phone's clean (un-noised) contribution. Stays on the phone; noise is added when the round size is known. */
export function auditVector(active: RiskModel, candidate: RiskModel, examples: LabelledExample[], persona: PersonaContext): number[] {
  const v = new Array<number>(AUDIT_DIM).fill(0);
  const recent = examples.slice(-AUDIT_K);
  const mine = groupsOf(persona).map((g) => AUDIT_GROUPS.indexOf(g));
  [active, candidate].forEach((model, m) => {
    for (const { x, y } of recent) {
      const f = flagged(model, x);
      for (const g of mine) {
        v[at(g, m, y ? 1 : 0)] += 1 / AUDIT_K;
        if (f) v[at(g, m, y ? 3 : 2)] += 1 / AUDIT_K;
      }
    }
  });
  return v;
}

/**
 * Phones whose noise is guaranteed to be in the unmasked sum: at least `threshold` phones are unmasked, and we
 * assume fewer than a third of the round's phones collude with the server (the signed-round assumption).
 */
export const honestContributors = (n: number, threshold: number) => Math.max(1, threshold - Math.ceil(n / 3) + 1);

/** Per-phone noise so that the honest phones' noise alone has standard deviation `sigma`. */
export const localSigma = (sigma: number, n: number, threshold: number) => sigma / Math.sqrt(honestContributors(n, threshold));

/** Box–Muller from a byte source (48-bit uniforms). */
export function gaussianFrom(randomBytes: (n: number) => Uint8Array): number {
  const u = () => {
    const b = randomBytes(6);
    return (b[0] * 2 ** 40 + b[1] * 2 ** 32 + ((b[2] << 24) >>> 0) + (b[3] << 16) + (b[4] << 8) + b[5] + 1) / (2 ** 48 + 1);
  };
  return Math.sqrt(-2 * Math.log(u())) * Math.cos(2 * Math.PI * u());
}

/** What actually enters secure aggregation: counts plus this phone's share of the noise, scaled for encoding. */
export function noisedAuditInput(
  delta: number[],
  sigma: number,
  rosterSize: number,
  threshold: number,
  randomBytes: (n: number) => Uint8Array,
): number[] {
  const s = localSigma(sigma, rosterSize, threshold);
  return delta.map((v) => (v + s * gaussianFrom(randomBytes)) * AUDIT_SCALE);
}

/** The payload queued on the phone for an audit round. */
export interface AuditContribution {
  schemaVersion: 1;
  purpose: 'audit';
  /** The candidate being audited (rounds are matched on it). */
  modelVersion: number;
  activeVersion: number;
  /** Clean counts; noise is added just before masking. */
  delta: number[];
  /** Target noise σ for the released sum, and Δ/σ (what the ledger charges). */
  sigma: number;
  sensitivityOverSigma: number;
}

export function auditContribution(
  active: RiskModel,
  candidate: RiskModel,
  examples: LabelledExample[],
  persona: PersonaContext,
  requestedRatio = MAX_AUDIT_RATIO,
): AuditContribution | null {
  if (examples.length === 0) return null;
  const ratio = Math.min(MAX_AUDIT_RATIO, requestedRatio > 0 ? requestedRatio : MAX_AUDIT_RATIO);
  return {
    schemaVersion: 1,
    purpose: 'audit',
    modelVersion: candidate.version,
    activeVersion: active.version,
    delta: auditVector(active, candidate, examples, persona),
    sigma: AUDIT_SENSITIVITY / ratio,
    sensitivityOverSigma: ratio,
  };
}

// ---- Report (server and dashboard) ----------------------------------------------

export interface RateEstimate {
  value: number | null;
  ci95: [number, number] | null;
}
export interface GroupAudit {
  group: AuditGroup;
  /** Estimated labelled weeks (noisy). */
  weeks: number;
  active: { fpr: RateEstimate; tpr: RateEstimate };
  candidate: { fpr: RateEstimate; tpr: RateEstimate };
  status: 'ok' | 'over_flagged' | 'under_served' | 'insufficient_data';
}
export interface AuditReport {
  phones: number;
  /** Noise std of each summed count (in weeks). */
  noiseStd: number;
  groups: GroupAudit[];
  passed: boolean;
}

export interface ReportOptions {
  /** Below this many estimated weeks of either class, a group's rates aren't shown. */
  minWeeks: number;
  maxFprRatio: number;
  minTprRatio: number;
  z: number;
}
export const DEFAULT_REPORT: ReportOptions = { minWeeks: 30, maxFprRatio: 1.25, minTprRatio: 0.8, z: 1.96 };

/**
 * Turn the summed counts (vector units, already divided by AUDIT_SCALE) into rates with 95% intervals that
 * include both sampling error and the DP noise. `noiseVar` is the variance of the noise in each summed
 * coordinate, in vector units.
 */
export function auditReport(
  sum: number[],
  o: { phones: number; noiseVar: number },
  opts: ReportOptions = DEFAULT_REPORT,
): AuditReport {
  const noise = Math.sqrt(o.noiseVar) * AUDIT_K;
  const count = (g: number, m: number, k: number) => Math.max(0, sum[at(g, m, k)] * AUDIT_K);
  const rate = (k: number, n: number): RateEstimate & { var: number } => {
    if (n < opts.minWeeks) return { value: null, ci95: null, var: Infinity };
    const p = Math.min(1, Math.max(0, k / n));
    // Delta method: sampling variance plus noise in numerator and denominator.
    const v = (p * (1 - p)) / n + (noise * noise * (1 + p * p)) / (n * n);
    const h = opts.z * Math.sqrt(v);
    return { value: p, ci95: [Math.max(0, p - h), Math.min(1, p + h)], var: v };
  };
  const rows = AUDIT_GROUPS.map((group, g) => {
    const per = AUDIT_MODELS.map((_, m) => ({
      fpr: rate(count(g, m, 2), count(g, m, 0)),
      tpr: rate(count(g, m, 3), count(g, m, 1)),
    }));
    return { group, g, per, weeks: count(g, 1, 0) + count(g, 1, 1) };
  });
  const ref = rows[0].per[1];
  const groups: GroupAudit[] = rows.map(({ group, per, weeks }, i) => {
    const strip = (r: RateEstimate & { var: number }): RateEstimate => ({ value: r.value, ci95: r.ci95 });
    const cand = per[1];
    let status: GroupAudit['status'] = 'ok';
    if (cand.fpr.value === null || cand.tpr.value === null) status = 'insufficient_data';
    else if (i > 0 && ref.fpr.value !== null && ref.tpr.value !== null) {
      // Ratio rule plus significance, as in the trial audit (fairness.ts).
      const zf = (cand.fpr.value - ref.fpr.value) / Math.sqrt(cand.fpr.var + ref.fpr.var);
      const zt = (cand.tpr.value - ref.tpr.value) / Math.sqrt(cand.tpr.var + ref.tpr.var);
      if (ref.fpr.value > 0 && cand.fpr.value / ref.fpr.value > opts.maxFprRatio && zf > opts.z) status = 'over_flagged';
      else if (ref.tpr.value > 0 && cand.tpr.value / ref.tpr.value < opts.minTprRatio && zt < -opts.z) status = 'under_served';
    }
    return {
      group,
      weeks: Math.round(weeks),
      active: { fpr: strip(per[0].fpr), tpr: strip(per[0].tpr) },
      candidate: { fpr: strip(cand.fpr), tpr: strip(cand.tpr) },
      status,
    };
  });
  return {
    phones: o.phones,
    noiseStd: noise,
    groups,
    passed: groups.every((g) => g.status === 'ok' || g.status === 'insufficient_data'),
  };
}
