import { describe, expect, it } from 'vitest';
import {
  AUDIT_DIM,
  AUDIT_SENSITIVITY,
  auditReport,
  honestContributors,
  localSigma,
  noisedAuditInput,
} from '../audit';
import { DEFAULT_BUDGET, emptyLedger, eventCost, fits, record, spend, spentNow, updateRatio, type LedgerEvent } from '../ledger';

const at = (day: number) => new Date(Date.UTC(2026, 10, 1 + day)).toISOString();
const trigger = (day: number): LedgerEvent => ({ kind: 'trigger', at: at(day), epsilon: 3 });
const update = (day: number, z = 1): LedgerEvent => ({ kind: 'model_update', at: at(day), sensitivityOverSigma: updateRatio(z) });

describe('privacy budget ledger (RDP accountant)', () => {
  it('prices single events: pure ε exactly, Gaussian via RDP at δ = 1e-6', () => {
    expect(eventCost(trigger(0))).toBeCloseTo(3, 6);
    expect(eventCost(update(0, 1))).toBeCloseTo(11.69, 1);
    expect(eventCost(update(0, 2))).toBeCloseTo(5.22, 1);
    expect(eventCost(update(0, 4))).toBeCloseTo(2.42, 1);
  });

  it('composes far better than adding ε, and never worse', () => {
    const four = [update(0), update(7), update(14), update(21)];
    const s = spend(four).epsilon;
    expect(s).toBeLessThan(4 * eventCost(update(0)));
    expect(s).toBeGreaterThan(eventCost(update(0)));
    // Pure events: the bound is never worse than the plain sum.
    expect(spend([trigger(0), trigger(1), trigger(2), trigger(3)]).epsilon).toBeLessThanOrEqual(12 + 1e-9);
    expect(spend([...four, trigger(0)]).epsilon).toBeLessThanOrEqual(3 + s + 1e-9);
  });

  it('holds back what would pass the budget, and frees it as old events leave the window', () => {
    let l = emptyLedger();
    const now = new Date(at(21));
    for (const e of [trigger(0), update(0), trigger(7), update(7), trigger(14)]) l = record(l, [e], now);
    expect(spentNow(l, now).epsilon).toBeLessThan(DEFAULT_BUDGET);
    expect(fits(l, [update(21)], now)).toBe(false);
    expect(fits(l, [trigger(21)], now)).toBe(true);
    // 29 days on, the first week's events no longer count.
    const later = new Date(at(29));
    expect(fits(l, [update(29)], later)).toBe(true);
    expect(record(l, [], later).events).toHaveLength(3);
  });
});

describe('distributed noise for fairness audits', () => {
  it('counts only the phones guaranteed to be honest and in the sum', () => {
    // Signed round of 12: threshold 9, at most 3 colluding phones.
    expect(honestContributors(12, 9)).toBe(6);
    expect(localSigma(12, 12, 9)).toBeCloseTo(12 / Math.sqrt(6), 9);
    expect(honestContributors(3, 1)).toBe(1); // never below one
  });

  it('adds noise of the right size to each coordinate', () => {
    const bytes = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
    const sigma = AUDIT_SENSITIVITY;
    const samples: number[] = [];
    for (let i = 0; i < 500; i++) samples.push(...noisedAuditInput(new Array(AUDIT_DIM).fill(0), sigma, 12, 9, bytes).map((x) => x * 16));
    const sd = Math.sqrt(samples.reduce((s, x) => s + x * x, 0) / samples.length);
    expect(sd).toBeGreaterThan(localSigma(sigma, 12, 9) * 0.95);
    expect(sd).toBeLessThan(localSigma(sigma, 12, 9) * 1.05);
  });

  it('flags a candidate that over-flags one group, and passes one that does not', () => {
    // Build a summed vector by hand: (group, model, [neg, pos, fp, tp]) in weeks / K.
    const K = 8;
    const sum = new Array(AUDIT_DIM).fill(0);
    const put = (g: number, m: number, v: number[]) => v.forEach((x, k) => (sum[(g * 2 + m) * 4 + k] = x / K));
    for (let g = 0; g < 5; g++) {
      put(g, 0, [800, 200, 80, 140]);
      put(g, 1, [800, 200, 80, 140]);
    }
    expect(auditReport(sum, { phones: 125, noiseVar: 0 }).passed).toBe(true);
    put(2, 1, [800, 200, 240, 140]); // part-time or carers: three times the false flags
    put(3, 1, [800, 200, 80, 60]); // neurodivergent: far fewer caught
    const r = auditReport(sum, { phones: 125, noiseVar: 0 });
    expect(r.passed).toBe(false);
    expect(r.groups.map((g) => g.status)).toEqual(['ok', 'ok', 'over_flagged', 'under_served', 'ok']);
    // With heavy noise the same difference is no longer significant: the report says so rather than guessing.
    expect(auditReport(sum, { phones: 125, noiseVar: (400 / K) ** 2 }).groups[2].status).not.toBe('over_flagged');
    // Tiny groups are not shown.
    put(4, 1, [10, 2, 1, 1]);
    expect(auditReport(sum, { phones: 125, noiseVar: 0 }).groups[4]).toMatchObject({ status: 'insufficient_data', candidate: { fpr: { value: null } } });
  });
});
