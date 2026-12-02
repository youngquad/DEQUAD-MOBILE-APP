/**
 * Bias auditing.
 *
 * Runs on aggregated, consented evaluation data (e.g. during the partner
 * university trial, where outcomes are known) or in simulation. It checks
 * whether the system flags some groups – commuter, neurodivergent,
 * widening-participation – more often *when they are not actually at risk*
 * (false-positive-rate parity), and whether it misses at-risk students in
 * some groups more than others (equal opportunity / TPR parity).
 *
 * A group with fewer than `minGroupSize` records is reported as
 * "insufficient data" rather than producing a misleading rate, and so that
 * small groups cannot be singled out.
 */

export interface AuditRecord {
  /** Group labels this record belongs to, e.g. ["commuter", "first_generation"]. */
  groups: string[];
  flagged: boolean;
  /** Ground truth from the trial: did the student later withdraw / self-report serious difficulty? */
  atRisk: boolean;
}

export interface GroupMetrics {
  group: string;
  n: number;
  flagRate: number | null;
  falsePositiveRate: number | null;
  truePositiveRate: number | null;
  /** FPR(group) / FPR(reference). >1.25 means over-flagged. */
  fprRatio: number | null;
  /** TPR(group) / TPR(reference). <0.8 means at-risk students are missed. */
  tprRatio: number | null;
  status: 'ok' | 'over_flagged' | 'under_served' | 'insufficient_data';
}

export interface AuditReport {
  reference: GroupMetrics;
  groups: GroupMetrics[];
  passed: boolean;
}

export interface AuditOptions {
  minGroupSize: number;
  maxFprRatio: number;
  minTprRatio: number;
  /**
   * A gap must also be statistically significant (two-proportion z-test,
   * group vs everyone else) before it fails the audit. At low base rates a
   * ratio rule alone flags random noise in small groups.
   */
  zCritical: number;
}

export const DEFAULT_AUDIT: AuditOptions = { minGroupSize: 30, maxFprRatio: 1.25, minTprRatio: 0.8, zCritical: 1.96 };

/** Two-proportion z statistic for k1/n1 vs k2/n2 (positive when the first is higher). */
export function twoProportionZ(k1: number, n1: number, k2: number, n2: number): number {
  if (n1 === 0 || n2 === 0) return 0;
  const p = (k1 + k2) / (n1 + n2);
  const se = Math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2));
  return se === 0 ? 0 : (k1 / n1 - k2 / n2) / se;
}

function rates(records: AuditRecord[]) {
  const negatives = records.filter((r) => !r.atRisk);
  const positives = records.filter((r) => r.atRisk);
  const fp = negatives.filter((r) => r.flagged).length;
  const tp = positives.filter((r) => r.flagged).length;
  return {
    n: records.length,
    flagRate: records.length ? records.filter((r) => r.flagged).length / records.length : null,
    fpr: negatives.length ? fp / negatives.length : null,
    tpr: positives.length ? tp / positives.length : null,
  };
}

const ratio = (a: number | null, b: number | null) =>
  a === null || b === null ? null : b === 0 ? (a === 0 ? 1 : Infinity) : a / b;

/** Compare every group with the whole population (the reference). */
export function auditFairness(records: AuditRecord[], opts: AuditOptions = DEFAULT_AUDIT): AuditReport {
  const all = rates(records);
  const reference: GroupMetrics = {
    group: 'all_students',
    n: all.n,
    flagRate: all.flagRate,
    falsePositiveRate: all.fpr,
    truePositiveRate: all.tpr,
    fprRatio: 1,
    tprRatio: 1,
    status: 'ok',
  };

  const names = [...new Set(records.flatMap((r) => r.groups))].sort();
  const groups = names.map<GroupMetrics>((group) => {
    const subset = records.filter((r) => r.groups.includes(group));
    const g = rates(subset);
    if (g.n < opts.minGroupSize) {
      return {
        group,
        n: g.n,
        flagRate: null,
        falsePositiveRate: null,
        truePositiveRate: null,
        fprRatio: null,
        tprRatio: null,
        status: 'insufficient_data',
      };
    }
    const fprRatio = ratio(g.fpr, all.fpr);
    const tprRatio = ratio(g.tpr, all.tpr);
    const rest = records.filter((r) => !r.groups.includes(group));
    const count = (rs: AuditRecord[], atRisk: boolean) => {
      const pool = rs.filter((r) => r.atRisk === atRisk);
      return { k: pool.filter((r) => r.flagged).length, n: pool.length };
    };
    const [gNeg, rNeg, gPos, rPos] = [count(subset, false), count(rest, false), count(subset, true), count(rest, true)];
    const fprZ = twoProportionZ(gNeg.k, gNeg.n, rNeg.k, rNeg.n);
    const tprZ = twoProportionZ(gPos.k, gPos.n, rPos.k, rPos.n);
    const status: GroupMetrics['status'] =
      fprRatio !== null && fprRatio > opts.maxFprRatio && fprZ > opts.zCritical
        ? 'over_flagged'
        : tprRatio !== null && tprRatio < opts.minTprRatio && tprZ < -opts.zCritical
          ? 'under_served'
          : 'ok';
    return {
      group,
      n: g.n,
      flagRate: g.flagRate,
      falsePositiveRate: g.fpr,
      truePositiveRate: g.tpr,
      fprRatio,
      tprRatio,
      status,
    };
  });

  return { reference, groups, passed: groups.every((g) => g.status === 'ok' || g.status === 'insufficient_data') };
}
