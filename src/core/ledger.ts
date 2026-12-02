/**
 * Privacy budget ledger: a Rényi differential privacy (RDP) accountant that
 * runs on the phone.
 *
 * Every payload that leaves the phone spends some privacy. The ledger records
 * each one and works out the student's TOTAL privacy loss over a rolling
 * window, using RDP composition (Mironov 2017), which is much tighter than
 * adding ε values up. Before anything new is queued, the app asks whether it
 * fits the budget; if not, it isn't sent.
 *
 * What is counted (local DP: an observer who sees everything sent, including
 * the server, colluding or not):
 *  - Weekly trigger: k-ary randomised response, pure ε-LDP (ε split over 3
 *    fields). RDP of pure ε-DP: min(ε, α·ε²/2) (Bun & Steinke 2016).
 *  - Model update or fairness-audit contribution: Gaussian mechanism on a
 *    vector whose possible values differ by at most Δ (L2), with noise σ.
 *    RDP(α) = α·Δ²/(2σ²). For a model update Δ = 2·clip (any change to the
 *    student's data can move the clipped gradient anywhere in the clip ball).
 *
 * Conversion to (ε, δ) uses the bound of Canonne, Kamath & Steinke (2020):
 *   ε = RDP(α) + ln((α−1)/α) − (ln δ + ln α)/(α−1), minimised over α.
 * Pure events can also be composed directly (Σε, δ = 0); we report the better
 * of the two.
 */

export const DELTA = 1e-6;
/** Rolling window over which the budget applies. */
export const WINDOW_DAYS = 28;
/** Default cap on ε over the window (δ = DELTA). A build can lower it, never raise it at run time. */
export const DEFAULT_BUDGET = 30;

const ALPHAS = [1.25, 1.5, 1.75, 2, 2.5, 3, 3.5, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 32, 48, 64, 96, 128, 256];

export type LedgerEvent =
  | { kind: 'trigger'; at: string; epsilon: number }
  | {
      kind: 'model_update' | 'fairness_audit';
      at: string;
      /** L2 sensitivity divided by noise σ. */
      sensitivityOverSigma: number;
    };

export interface Ledger {
  events: LedgerEvent[];
}

export const emptyLedger = (): Ledger => ({ events: [] });

const pureRdp = (eps: number, a: number) => Math.min(eps, (a * eps * eps) / 2);
const gaussRdp = (ratio: number, a: number) => (a * ratio * ratio) / 2;

/** Sensitivity/σ of one model update: Δ = 2·clip, σ = z·clip, so 2/z. */
export const updateRatio = (noiseMultiplier: number) => 2 / noiseMultiplier;

export interface Spend {
  epsilon: number;
  delta: number;
  /** Events counted (inside the window). */
  events: number;
}

export function inWindow(l: Ledger, now: Date, days = WINDOW_DAYS): LedgerEvent[] {
  const from = now.getTime() - days * 86_400_000;
  return l.events.filter((e) => Date.parse(e.at) > from);
}

/** Total privacy loss of a set of events, as (ε, δ = DELTA). */
export function spend(events: LedgerEvent[], delta = DELTA): Spend {
  if (events.length === 0) return { epsilon: 0, delta, events: 0 };
  const pureSum = events.reduce((s, e) => s + (e.kind === 'trigger' ? e.epsilon : 0), 0);
  const gauss = events.filter((e) => e.kind !== 'trigger') as Extract<LedgerEvent, { sensitivityOverSigma: number }>[];
  const convert = (rdp: (a: number) => number) =>
    Math.min(...ALPHAS.map((a) => rdp(a) + Math.log((a - 1) / a) - (Math.log(delta) + Math.log(a)) / (a - 1)));
  // 1. Everything through RDP.
  const viaRdp = convert((a) =>
    events.reduce((s, e) => s + (e.kind === 'trigger' ? pureRdp(e.epsilon, a) : gaussRdp(e.sensitivityOverSigma, a)), 0),
  );
  // 2. Pure events summed directly, plus the Gaussian ones through RDP (basic composition of the two parts).
  const split = pureSum + (gauss.length ? convert((a) => gauss.reduce((s, e) => s + gaussRdp(e.sensitivityOverSigma, a), 0)) : 0);
  return { epsilon: Math.max(0, Math.min(viaRdp, split)), delta, events: events.length };
}

export const spentNow = (l: Ledger, now: Date) => spend(inWindow(l, now));

/** Would adding these events keep the window's total within the budget? */
export function fits(l: Ledger, add: LedgerEvent[], now: Date, budget = DEFAULT_BUDGET): boolean {
  return spend([...inWindow(l, now), ...add]).epsilon <= budget;
}

/** Record events, dropping ones too old to matter. */
export function record(l: Ledger, add: LedgerEvent[], now: Date): Ledger {
  return { events: [...inWindow(l, now), ...add] };
}

/** Privacy loss of a single event on its own, for display. */
export const eventCost = (e: LedgerEvent) => spend([e]).epsilon;
