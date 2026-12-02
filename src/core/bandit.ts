/**
 * Closed-loop "Next Best Action" engine.
 *
 * A contextual Thompson-sampling bandit: for each (context, intervention) pair
 * it keeps a Beta(α, β) belief about the chance the intervention leads to
 * re-engagement. It samples from each belief and picks the best, so it keeps
 * exploring while it learns which nudges actually work for which kind of
 * student.
 *
 * Safety rules (enforced before the bandit chooses):
 *  - Every intervention is supportive; nothing punitive or disciplinary.
 *  - `tutor_checkin` puts a human in the loop and is only allowed if the
 *    student has opted in to tutor contact AND the risk band is elevated.
 *  - Each intervention has a cool-down so students are not nagged.
 *
 * Priors can be seeded from the debiased cohort-level efficacy that the
 * server learns from privatised triggers, so new students benefit from what
 * worked for others.
 */
import type { Rng } from './privacy';
import { gaussian } from './privacy';
import type { InterventionId, PersonaContext, RiskBand, RiskFactor } from './types';

export interface Intervention {
  id: InterventionId;
  title: string;
  body: string;
  /** Minimum days before the same intervention can be offered again. */
  cooldownDays: number;
  /** Requires a human (tutor) – gated behind explicit consent. */
  humanInLoop: boolean;
}

export const INTERVENTION_LIBRARY: Record<InterventionId, Intervention> = {
  peer_mentor_match: {
    id: 'peer_mentor_match',
    title: 'Meet a peer mentor',
    body: 'A student in a later year on your course has offered 20 minutes to chat about how they handled this point in the term.',
    cooldownDays: 14,
    humanInLoop: false,
  },
  study_skills_prompt: {
    id: 'study_skills_prompt',
    title: 'Try a 10-minute planning sprint',
    body: 'Break your next deadline into three small steps and put the first one in your calendar today.',
    cooldownDays: 5,
    humanInLoop: false,
  },
  service_signpost: {
    id: 'service_signpost',
    title: 'Support that fits',
    body: 'Based on what has changed, one of the support services below is likely to be a useful place to start. They are free and confidential.',
    cooldownDays: 10,
    humanInLoop: false,
  },
  self_reflection: {
    id: 'self_reflection',
    title: 'Quick reflection',
    body: 'What has been the hardest thing this week? Writing it down (only you can see it) often makes the next step clearer.',
    cooldownDays: 4,
    humanInLoop: false,
  },
  tutor_checkin: {
    id: 'tutor_checkin',
    title: 'Ask your personal tutor to check in',
    body: 'Your tutor will be asked to send you a short, friendly message. They will not see your activity data.',
    cooldownDays: 21,
    humanInLoop: true,
  },
};

export interface BetaArm {
  alpha: number;
  beta: number;
}

/** Keyed by `${contextKey}|${interventionId}`. */
export type BanditState = Record<string, BetaArm>;

export interface BanditContext {
  riskBand: RiskBand;
  primaryFactor: RiskFactor | null;
  persona: PersonaContext;
}

/** Coarse context key – coarse on purpose, so each arm gets enough data. */
export function contextKey(c: BanditContext): string {
  const p = c.persona;
  const personaTag =
    [p.commuter && 'c', p.partTimeOrCarer && 'p', p.neurodivergent && 'n', p.firstGeneration && 'f']
      .filter(Boolean)
      .join('') || '-';
  return `${c.riskBand}:${c.primaryFactor ?? 'none'}:${personaTag}`;
}

/** Sensible starting beliefs: matched interventions start slightly more optimistic. */
function priorFor(c: BanditContext, id: InterventionId): BetaArm {
  const matched: Partial<Record<RiskFactor, InterventionId[]>> = {
    deadlines: ['study_skills_prompt'],
    peers: ['peer_mentor_match'],
    support_access: ['service_signpost'],
    wellbeing: ['service_signpost', 'self_reflection'],
    study_time: ['study_skills_prompt'],
  };
  const isMatch = c.primaryFactor ? matched[c.primaryFactor]?.includes(id) : false;
  return isMatch ? { alpha: 2, beta: 1 } : { alpha: 1, beta: 1 };
}

/** Sample from Beta(α, β) using two Gamma draws (Marsaglia–Tsang). */
export function sampleBeta(a: number, b: number, rng: Rng): number {
  const x = sampleGamma(a, rng);
  const y = sampleGamma(b, rng);
  return x / (x + y);
}

function sampleGamma(k: number, rng: Rng): number {
  if (k < 1) return sampleGamma(k + 1, rng) * Math.pow(rng() || Number.MIN_VALUE, 1 / k);
  const d = k - 1 / 3;
  const c = 1 / Math.sqrt(9 * d);
  for (;;) {
    let x: number;
    let v: number;
    do {
      x = gaussian(rng);
      v = 1 + c * x;
    } while (v <= 0);
    v = v * v * v;
    const u = rng();
    if (u < 1 - 0.0331 * x ** 4) return d * v;
    if (Math.log(u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
  }
}

export interface ChooseOptions {
  allowTutorContact: boolean;
  /** Last time each intervention was offered (ISO date). */
  lastOffered: Partial<Record<InterventionId, string>>;
  now: Date;
}

export function eligibleInterventions(c: BanditContext, o: ChooseOptions): InterventionId[] {
  return (Object.keys(INTERVENTION_LIBRARY) as InterventionId[]).filter((id) => {
    const iv = INTERVENTION_LIBRARY[id];
    if (iv.humanInLoop && (!o.allowTutorContact || c.riskBand !== 'elevated')) return false;
    const last = o.lastOffered[id];
    if (last && o.now.getTime() - new Date(last).getTime() < iv.cooldownDays * 86_400_000) return false;
    return true;
  });
}

/** Pick the next best action, or null when risk is low or nothing is eligible. */
export function chooseIntervention(
  state: BanditState,
  c: BanditContext,
  o: ChooseOptions,
  rng: Rng,
): InterventionId | null {
  if (c.riskBand === 'low') return null;
  const key = contextKey(c);
  let best: InterventionId | null = null;
  let bestScore = -1;
  for (const id of eligibleInterventions(c, o)) {
    const arm = state[`${key}|${id}`] ?? priorFor(c, id);
    const s = sampleBeta(arm.alpha, arm.beta, rng);
    if (s > bestScore) {
      bestScore = s;
      best = id;
    }
  }
  return best;
}

/**
 * Record the outcome. `reengaged` should be measured, not assumed: e.g. drift
 * fell back below threshold within 14 days, or the student accepted and
 * completed the action.
 */
export function recordOutcome(
  state: BanditState,
  c: BanditContext,
  id: InterventionId,
  reengaged: boolean,
): BanditState {
  const k = `${contextKey(c)}|${id}`;
  const arm = state[k] ?? priorFor(c, id);
  return {
    ...state,
    [k]: reengaged ? { alpha: arm.alpha + 1, beta: arm.beta } : { alpha: arm.alpha, beta: arm.beta + 1 },
  };
}

/** How many real outcomes have been recorded for this arm (excludes the prior). */
export function observations(state: BanditState, c: BanditContext, id: InterventionId): number {
  const arm = state[`${contextKey(c)}|${id}`];
  if (!arm) return 0;
  const prior = priorFor(c, id);
  return arm.alpha + arm.beta - prior.alpha - prior.beta;
}

/** Posterior mean success rate – used for the transparent "why this suggestion" view. */
export function expectedSuccess(state: BanditState, c: BanditContext, id: InterventionId): number {
  const arm = state[`${contextKey(c)}|${id}`] ?? priorFor(c, id);
  return arm.alpha / (arm.alpha + arm.beta);
}
