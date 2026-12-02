/**
 * Weekly on-device assessment: events → features → drift vs personal
 * baseline → risk → next best action → (optional) privatised trigger and
 * federated update.
 */
import { chooseIntervention, type BanditContext, type BanditState } from './bandit';
import { driftSeries, type DriftScores } from './drift';
import { weeklySeries } from './features';
import { clientUpdate, DEFAULT_DP, type DpConfig, type LabelledExample } from './federated';
import { privatiseTrigger, type Rng } from './privacy';
import {
  explain,
  persistence,
  predict,
  primaryFactor,
  riskBand,
  toInput,
  type Explanation,
  type RiskModel,
} from './risk';
import { isoWeek } from './time';
import type {
  FederatedUpdate,
  InterventionId,
  NudgeTrigger,
  PersonaContext,
  RiskBand,
  RiskFactor,
  SignalEvent,
  WeeklyFeatures,
} from './types';

export interface Consent {
  /** Share privatised weekly triggers with the university support team. */
  shareTriggers: boolean;
  /** Contribute noised model updates to improve the shared model. */
  federatedLearning: boolean;
  /** Allow the "ask my tutor to check in" intervention. */
  tutorContact: boolean;
}

export const NO_CONSENT: Consent = { shareTriggers: false, federatedLearning: false, tutorContact: false };

export interface EngineInput {
  events: SignalEvent[];
  persona: PersonaContext;
  consent: Consent;
  cohortBucket: string;
  model: RiskModel;
  bandit: BanditState;
  lastOffered: Partial<Record<InterventionId, string>>;
  /** Total local-DP budget per weekly trigger. */
  epsilon?: number;
  /** DP policy for model updates (from the server, never weaker than DEFAULT_DP). */
  dp?: DpConfig;
}

export interface Assessment {
  /** The last complete week, which is what gets assessed. */
  week: WeeklyFeatures | null;
  series: WeeklyFeatures[];
  drift: DriftScores | null;
  probability: number;
  band: RiskBand;
  explanation: Explanation[];
  factor: RiskFactor | null;
  context: BanditContext;
  intervention: InterventionId | null;
  /** Present only with consent. Exactly what will be uploaded. */
  trigger: NudgeTrigger | null;
  /** Present only with consent. Exactly what will be uploaded. */
  federatedUpdate: FederatedUpdate | null;
}

/** Minimum weeks of history before any risk band other than "low" is shown. */
export const MIN_HISTORY_WEEKS = 3;

/**
 * Turn the student's own later check-ins into training labels:
 * y = 1 if they said they were struggling in the next 2 weeks,
 * y = 0 if they checked in during that window and did not,
 * otherwise unlabelled (skipped).
 */
export function labelledExamples(
  series: WeeklyFeatures[],
  drifts: DriftScores[],
  events: SignalEvent[],
): LabelledExample[] {
  const out: LabelledExample[] = [];
  const weekMs = 7 * 86_400_000;
  for (let i = MIN_HISTORY_WEEKS; i < series.length - 2; i++) {
    const from = new Date(series[i + 1].weekStart).getTime();
    const to = from + 2 * weekMs;
    const checkins = events.filter(
      (e) => e.kind === 'checkin' && new Date(e.at).getTime() >= from && new Date(e.at).getTime() < to,
    );
    if (checkins.length === 0) continue;
    const y = checkins.some((e) => e.kind === 'checkin' && e.struggling) ? 1 : 0;
    out.push({ x: toInput(drifts[i], persistence(drifts.slice(0, i + 1))), y });
  }
  return out;
}

/** The labelled weeks on this device, as used for training and for fairness audits. */
export function examplesFor(input: Pick<EngineInput, 'events' | 'persona'>, now: Date): LabelledExample[] {
  const series = weeklySeries(input.events, now).slice(0, -1);
  const { drifts } = driftSeries(series, input.persona);
  return labelledExamples(series, drifts, input.events);
}

export function assess(input: EngineInput, now: Date, rng: Rng): Assessment {
  const all = weeklySeries(input.events, now);
  // Exclude the current, partial week: a half-finished week looks like a drop-off.
  const series = all.slice(0, -1);
  const { drifts } = driftSeries(series, input.persona);
  const week = series.at(-1) ?? null;
  const drift = drifts.at(-1) ?? null;

  let probability = 0;
  let explanation: Explanation[] = [];
  if (drift && series.length >= MIN_HISTORY_WEEKS) {
    const x = toInput(drift, persistence(drifts));
    probability = predict(input.model, x);
    explanation = explain(input.model, x);
  }
  const band = riskBand(probability);
  const factor = primaryFactor(explanation);
  const context: BanditContext = { riskBand: band, primaryFactor: factor, persona: input.persona };

  const intervention = chooseIntervention(
    input.bandit,
    context,
    { allowTutorContact: input.consent.tutorContact, lastOffered: input.lastOffered, now },
    rng,
  );

  const trigger =
    input.consent.shareTriggers && week
      ? privatiseTrigger(
          {
            cohortBucket: input.cohortBucket,
            isoWeek: isoWeek(week.weekStart),
            riskBand: band,
            primaryFactor: factor,
            intervention,
          },
          input.epsilon ?? 3,
          rng,
        )
      : null;

  const federatedUpdate = input.consent.federatedLearning
    ? clientUpdate(input.model, labelledExamples(series, drifts, input.events), rng, input.dp ?? DEFAULT_DP)
    : null;

  return {
    week,
    series,
    drift,
    probability,
    band,
    explanation,
    factor,
    context,
    intervention,
    trigger,
    federatedUpdate,
  };
}
