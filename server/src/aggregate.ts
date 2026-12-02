/**
 * Cohort-level estimates from randomised triggers.
 *
 * Each field was randomised on-device with k-ary randomised response at ε/3.
 * We invert that to get unbiased counts, plus 95% confidence intervals, and
 * refuse to publish anything below `minReports`.
 */
import { debiasCounts, FACTORS, INTERVENTIONS, keepProbability, RISK_BANDS } from '../../src/core/privacy';
import type { NudgeTrigger } from '../../src/core/types';

export interface Estimate {
  /** Debiased estimate of how many students are truly in this category. */
  estimate: number;
  /** Same, as a share of reports (0–1), clamped for display. */
  share: number;
  /** 95% confidence interval for `share`, clamped to [0, 1]. */
  ci95: [number, number];
}

export type Summary =
  | {
      published: true;
      cohortBucket: string;
      isoWeek: string;
      epsilon: number;
      reports: number;
      riskBand: Record<string, Estimate>;
      primaryFactor: Record<string, Estimate>;
      intervention: Record<string, Estimate>;
      notes: string[];
    }
  | { published: false; cohortBucket: string; isoWeek: string; reason: string };

const clamp01 = (x: number) => Math.min(1, Math.max(0, x));

function estimateField<T extends string>(reports: T[], domain: readonly T[], perFieldEps: number): Record<T, Estimate> {
  const N = reports.length;
  const k = domain.length;
  const p = keepProbability(perFieldEps, k);
  const q = (1 - p) / (k - 1);
  const counts = debiasCounts(reports, domain, perFieldEps);
  const out = {} as Record<T, Estimate>;
  for (const v of domain) {
    const observed = reports.filter((r) => r === v).length / N;
    // Var(π̂) = λ(1−λ) / (N (p−q)²), where λ is the observed report rate.
    const se = Math.sqrt((observed * (1 - observed)) / N) / (p - q);
    const share = counts[v] / N;
    out[v] = {
      estimate: Math.round(counts[v] * 10) / 10,
      share: clamp01(share),
      ci95: [clamp01(share - 1.96 * se), clamp01(share + 1.96 * se)],
    };
  }
  return out;
}

export function summarise(
  triggers: NudgeTrigger[],
  cohortBucket: string,
  isoWeek: string,
  minReports: number,
): Summary {
  // Reports made with different ε can't be pooled with a single inversion; use the most common one.
  const byEps = new Map<number, NudgeTrigger[]>();
  for (const t of triggers) byEps.set(t.epsilon, [...(byEps.get(t.epsilon) ?? []), t]);
  const [epsilon, group] = [...byEps.entries()].sort((a, b) => b[1].length - a[1].length)[0] ?? [NaN, []];

  if (group.length < minReports) {
    // Don't reveal the exact count: that would itself leak participation in small cohorts.
    return { published: false, cohortBucket, isoWeek, reason: `fewer than ${minReports} reports` };
  }

  const perField = epsilon / 3;
  return {
    published: true,
    cohortBucket,
    isoWeek,
    epsilon,
    reports: group.length,
    riskBand: estimateField(group.map((t) => t.riskBand), RISK_BANDS, perField),
    primaryFactor: estimateField(group.map((t) => t.primaryFactor), FACTORS, perField),
    intervention: estimateField(group.map((t) => t.intervention), INTERVENTIONS, perField),
    notes: [
      'All figures are statistical estimates from randomised reports; no individual report is reliable on its own.',
      'primaryFactor and intervention include a uniform background from students with nothing to report; compare categories against each other and across weeks, not against zero.',
    ],
  };
}
