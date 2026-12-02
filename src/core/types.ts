/**
 * Shared types for the on-device engine.
 *
 * Privacy rule: everything in this file except `NudgeTrigger` and
 * `FederatedUpdate` stays on the student's device. Those two types are the
 * only shapes that may ever be transmitted, and neither carries a student
 * identifier or raw behavioural data.
 */

export type ISODate = string;

/** Raw behavioural signals recorded on-device. Never transmitted. */
export type SignalEvent =
  | {
      kind: 'submission';
      at: ISODate; // when it was submitted
      deadline: ISODate;
      moduleCode: string;
    }
  | {
      kind: 'collaboration';
      at: ISODate;
      /** Number of peer interactions in this session (study group, forum reply, shared doc edit). */
      interactions: number;
    }
  | {
      kind: 'help_seeking';
      at: ISODate;
      service: SupportService;
    }
  | {
      kind: 'checkin';
      at: ISODate;
      /** 1 (struggling) – 5 (thriving). Explicit, opt-in self-report. */
      mood: 1 | 2 | 3 | 4 | 5;
      /** Optional explicit "I'm finding things hard" flag – used as a training label. */
      struggling?: boolean;
    }
  | {
      kind: 'study_session';
      at: ISODate;
      minutes: number;
    };

export type SupportService =
  | 'academic_skills'
  | 'library'
  | 'wellbeing'
  | 'disability'
  | 'finance'
  | 'careers'
  | 'personal_tutor';

/** Features computed for one ISO week. Missing data is `null`, never zero-filled. */
export interface WeeklyFeatures {
  weekStart: ISODate;
  /** Mean hours submitted before deadline (negative = late). */
  submissionLeadHours: number | null;
  /** Total peer interactions. */
  collaboration: number;
  /** Number of help-seeking contacts. */
  helpSeekingContacts: number;
  /** Distinct services contacted – high values with no resolution = fragmentation. */
  helpSeekingServices: number;
  /** Mean self-reported mood. */
  mood: number | null;
  /** Total self-study minutes. */
  studyMinutes: number;
}

export type FeatureKey = Exclude<keyof WeeklyFeatures, 'weekStart'>;

export const FEATURE_KEYS: FeatureKey[] = [
  'submissionLeadHours',
  'collaboration',
  'helpSeekingContacts',
  'helpSeekingServices',
  'mood',
  'studyMinutes',
];

/**
 * Student-declared context. Used only on-device to (a) calibrate what
 * "normal" looks like and (b) personalise interventions. Entirely optional.
 */
export interface PersonaContext {
  commuter: boolean;
  partTimeOrCarer: boolean;
  neurodivergent: boolean;
  firstGeneration: boolean;
}

export const EMPTY_PERSONA: PersonaContext = {
  commuter: false,
  partTimeOrCarer: false,
  neurodivergent: false,
  firstGeneration: false,
};

export type RiskBand = 'low' | 'emerging' | 'elevated';

export type RiskFactor = 'deadlines' | 'peers' | 'support_access' | 'wellbeing' | 'study_time';

export type InterventionId =
  | 'peer_mentor_match'
  | 'study_skills_prompt'
  | 'service_signpost'
  | 'self_reflection'
  | 'tutor_checkin';

/**
 * The ONLY per-student message that leaves the device.
 * - No student ID, no module codes, no raw signals, no timestamps finer than a week.
 * - `riskBand` is passed through randomised response (local differential privacy).
 * - Sent only if the student has consented to share triggers.
 */
export interface NudgeTrigger {
  schemaVersion: 1;
  /** Coarse cohort bucket chosen by the institution, e.g. "FT-UG-Y1". */
  cohortBucket: string;
  /** ISO week, e.g. "2026-W49". */
  isoWeek: string;
  riskBand: RiskBand;
  /** Broad category of the strongest drift signal – not the value. */
  primaryFactor: RiskFactor;
  /** Which intervention the on-device engine selected (for aggregate efficacy stats). */
  intervention: InterventionId;
  /** Privacy parameter used for this trigger, so the server can debias aggregates. */
  epsilon: number;
}

/** Noised, clipped model update for federated averaging. Contains no raw data. */
export interface FederatedUpdate {
  schemaVersion: 1;
  modelVersion: number;
  /** Clipped + Gaussian-noised gradient over the model weights. */
  delta: number[];
  /** Number of local examples (rounded up to a bucket to avoid leaking activity level). */
  exampleBucket: number;
  clipNorm: number;
  noiseMultiplier: number;
}
