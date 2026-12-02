/**
 * Feasibility simulation (evidence for the proposal).
 *
 * Builds a synthetic cohort where personas have legitimately different
 * "normal" behaviour, and ~20% of students disengage mid-term. Compares:
 *   A) a legacy-style rule: flag anyone below fixed cohort-wide thresholds
 *   B) this engine: drift from each student's own baseline
 * on (1) fairness – false-positive-rate parity across personas – and
 * (2) how early disengaging students are flagged.
 *
 * Run with `npm run simulate` to see the printed table.
 */
import { describe, expect, it } from 'vitest';
import { driftSeries } from '../drift';
import { weeklySeries } from '../features';
import { auditFairness, type AuditRecord } from '../fairness';
import { mulberry32 } from '../privacy';
import { DEFAULT_MODEL, persistence, predict, toInput } from '../risk';
import { simulateStudent } from '../simulate';
import { addDays } from '../time';
import type { PersonaContext, WeeklyFeatures } from '../types';

const WEEKS = 12;
const START = new Date('2026-09-28T00:00:00Z');
const NOW = addDays(START, WEEKS * 7 + 1);

function randomPersona(rng: () => number): PersonaContext {
  return {
    commuter: rng() < 0.3,
    partTimeOrCarer: rng() < 0.15,
    neurodivergent: rng() < 0.15,
    firstGeneration: rng() < 0.3,
  };
}

function groupsOf(p: PersonaContext): string[] {
  return (Object.keys(p) as (keyof PersonaContext)[]).filter((k) => p[k]);
}

/** Legacy rule: fixed thresholds on absolute engagement, same for everyone. */
function legacyFlag(w: WeeklyFeatures): boolean {
  let hits = 0;
  if (w.collaboration < 4) hits++;
  if ((w.submissionLeadHours ?? 99) < 12) hits++;
  if (w.studyMinutes < 300) hits++;
  if (w.helpSeekingServices >= 2) hits++;
  return hits >= 2;
}

function runCohort(n: number, seed: number) {
  const rng = mulberry32(seed);
  const legacy: AuditRecord[] = [];
  const engine: AuditRecord[] = [];
  const legacyLead: number[] = [];
  const engineLead: number[] = [];

  for (let s = 0; s < n; s++) {
    const persona = randomPersona(rng);
    const disengageAtWeek = rng() < 0.2 ? 5 + Math.floor(rng() * 4) : null;
    const events = simulateStudent({ persona, disengageAtWeek, weeks: WEEKS }, START, rng);
    const series = weeklySeries(events, NOW).slice(0, WEEKS);
    const { drifts } = driftSeries(series, persona);

    let legacyFirst: number | null = null;
    let engineFirst: number | null = null;
    let legacyEver = false;
    let engineEver = false;
    for (let w = 3; w < WEEKS; w++) {
      const lf = legacyFlag(series[w]);
      const p = predict(DEFAULT_MODEL, toInput(drifts[w], persistence(drifts.slice(0, w + 1))));
      const ef = p >= 0.6;
      if (lf) {
        legacyEver = true;
        if (legacyFirst === null) legacyFirst = w;
      }
      if (ef) {
        engineEver = true;
        if (engineFirst === null) engineFirst = w;
      }
    }
    const atRisk = disengageAtWeek !== null;
    const groups = groupsOf(persona);
    legacy.push({ groups, flagged: legacyEver, atRisk });
    engine.push({ groups, flagged: engineEver, atRisk });
    if (atRisk) {
      if (legacyFirst !== null && legacyFirst >= disengageAtWeek) legacyLead.push(legacyFirst - disengageAtWeek);
      if (engineFirst !== null && engineFirst >= disengageAtWeek) engineLead.push(engineFirst - disengageAtWeek);
    }
  }
  return { legacy, engine, legacyLead, engineLead };
}

const avg = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : NaN);
const pct = (x: number | null) => (x === null ? '  n/a' : `${(x * 100).toFixed(1).padStart(5)}%`);

describe('feasibility simulation: personal-baseline engine vs legacy thresholds', () => {
  const { legacy, engine, legacyLead, engineLead } = runCohort(2000, 42);
  const legacyAudit = auditFairness(legacy);
  const engineAudit = auditFairness(engine);

  it('prints a comparison table', () => {
    const rows = [legacyAudit.reference, ...legacyAudit.groups].map((g, i) => {
      const e = [engineAudit.reference, ...engineAudit.groups][i];
      return `${g.group.padEnd(16)} n=${String(g.n).padStart(4)} | legacy FPR ${pct(g.falsePositiveRate)} TPR ${pct(
        g.truePositiveRate,
      )} ${g.status.padEnd(13)} | engine FPR ${pct(e.falsePositiveRate)} TPR ${pct(e.truePositiveRate)} ${e.status}`;
    });
    console.log(
      [
        '',
        ...rows,
        '',
        `Weeks from disengagement onset to first flag – legacy: ${avg(legacyLead).toFixed(2)} (n=${legacyLead.length}), engine: ${avg(
          engineLead,
        ).toFixed(2)} (n=${engineLead.length})`,
        '',
      ].join('\n'),
    );
  });

  it('legacy thresholds over-flag students whose normal pattern differs', () => {
    expect(legacyAudit.passed).toBe(false);
  });

  const worstFprRatio = (a: typeof engineAudit) =>
    Math.max(...a.groups.map((g) => g.fprRatio ?? 0));

  it('the engine sharply reduces the disparity between groups', () => {
    // Legacy: the worst-affected group is flagged 2–3× as often as average when not at risk.
    expect(worstFprRatio(legacyAudit)).toBeGreaterThan(2);
    // Engine: disparity is much smaller, and the worst group's FPR is below the legacy *average*.
    expect(worstFprRatio(engineAudit)).toBeLessThan(worstFprRatio(legacyAudit) / 1.5);
    const worstEngineFpr = Math.max(...engineAudit.groups.map((g) => g.falsePositiveRate ?? 0));
    expect(worstEngineFpr).toBeLessThan(legacyAudit.reference.falsePositiveRate!);
  });

  // KNOWN OPEN ISSUE (WP4): across random seeds, part-time/carer and commuter
  // students still show a small residual over-flagging (FPR ≈1.5–1.9× the
  // cohort average, vs 2–3× for legacy rules), which the audit sometimes
  // reports as significant. Closing this gap – e.g. per-persona threshold
  // calibration driven by the audit – is part of the funded R&D.

  it('the engine has a lower overall false-positive rate', () => {
    expect(engineAudit.reference.falsePositiveRate!).toBeLessThan(legacyAudit.reference.falsePositiveRate!);
  });

  it('the engine still catches most disengaging students', () => {
    expect(engineAudit.reference.truePositiveRate!).toBeGreaterThan(0.7);
  });
});
