/**
 * App state, persisted only to on-device storage.
 *
 * Nothing in here is sent anywhere. The only outbound payloads are the
 * privatised trigger and federated update produced by `assess()`, which are
 * placed in `outbox` for transparent review on the Privacy screen.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import * as Crypto from 'expo-crypto';
import React, { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useRef } from 'react';
import { recordOutcome, type BanditContext, type BanditState } from '../core/bandit';
import { assess, NO_CONSENT, type Assessment, type Consent } from '../core/engine';
import type { Rng } from '../core/privacy';
import { mulberry32 } from '../core/privacy';
import { DEFAULT_MODEL, type RiskModel } from '../core/risk';
import { simulateStudent } from '../core/simulate';
import { addDays } from '../core/time';
import { uploadTriggers } from './upload';
import {
  EMPTY_PERSONA,
  type FederatedUpdate,
  type InterventionId,
  type NudgeTrigger,
  type PersonaContext,
  type SignalEvent,
} from '../core/types';

const STORAGE_KEY = 'dequad/state/v1';

export interface PendingOutcome {
  intervention: InterventionId;
  context: BanditContext;
  offeredAt: string;
  accepted: boolean;
}

export interface OutboxItem {
  id: string;
  createdAt: string;
  kind: 'trigger' | 'federated_update';
  payload: NudgeTrigger | FederatedUpdate;
}

export interface AppState {
  hydrated: boolean;
  onboarded: boolean;
  events: SignalEvent[];
  persona: PersonaContext;
  consent: Consent;
  cohortBucket: string;
  model: RiskModel;
  bandit: BanditState;
  lastOffered: Partial<Record<InterventionId, string>>;
  pending: PendingOutcome | null;
  outbox: OutboxItem[];
  lastAssessedWeek: string | null;
}

const INITIAL: AppState = {
  hydrated: false,
  onboarded: false,
  events: [],
  persona: EMPTY_PERSONA,
  consent: NO_CONSENT,
  cohortBucket: 'FT-UG-Y1',
  model: DEFAULT_MODEL,
  bandit: {},
  lastOffered: {},
  pending: null,
  outbox: [],
  lastAssessedWeek: null,
};

type Action =
  | { type: 'hydrate'; state: Partial<AppState> }
  | { type: 'completeOnboarding'; consent: Consent; persona: PersonaContext; cohortBucket: string }
  | { type: 'setConsent'; consent: Consent }
  | { type: 'setPersona'; persona: PersonaContext }
  | { type: 'log'; event: SignalEvent }
  | { type: 'loadDemo'; events: SignalEvent[] }
  | { type: 'offer'; pending: PendingOutcome }
  | { type: 'respondToOffer'; accepted: boolean }
  | { type: 'reportOutcome'; helped: boolean }
  | { type: 'queue'; items: OutboxItem[]; week: string }
  | { type: 'clearOutbox' }
  | { type: 'removeFromOutbox'; ids: string[] }
  | { type: 'wipe' };

function reducer(s: AppState, a: Action): AppState {
  switch (a.type) {
    case 'hydrate':
      return { ...s, ...a.state, hydrated: true };
    case 'completeOnboarding':
      return { ...s, onboarded: true, consent: a.consent, persona: a.persona, cohortBucket: a.cohortBucket };
    case 'setConsent': {
      // Withdrawing consent also drops anything queued but not yet sent.
      const outbox = s.outbox.filter(
        (o) =>
          (o.kind === 'trigger' && a.consent.shareTriggers) ||
          (o.kind === 'federated_update' && a.consent.federatedLearning),
      );
      return { ...s, consent: a.consent, outbox };
    }
    case 'setPersona':
      return { ...s, persona: a.persona };
    case 'log':
      return { ...s, events: [...s.events, a.event] };
    case 'loadDemo':
      return { ...s, events: a.events, pending: null, lastOffered: {}, lastAssessedWeek: null };
    case 'offer':
      return {
        ...s,
        pending: a.pending,
        lastOffered: { ...s.lastOffered, [a.pending.intervention]: a.pending.offeredAt },
      };
    case 'respondToOffer':
      if (!s.pending) return s;
      if (!a.accepted) {
        // "Not now" is a (weak) negative signal for this context.
        return {
          ...s,
          bandit: recordOutcome(s.bandit, s.pending.context, s.pending.intervention, false),
          pending: null,
        };
      }
      return { ...s, pending: { ...s.pending, accepted: true } };
    case 'reportOutcome':
      if (!s.pending) return s;
      return {
        ...s,
        bandit: recordOutcome(s.bandit, s.pending.context, s.pending.intervention, a.helped),
        pending: null,
      };
    case 'queue': {
      // There is no federated-learning server yet, so keep only the newest few model updates.
      const outbox = [...s.outbox, ...a.items];
      const fl = outbox.filter((o) => o.kind === 'federated_update');
      const dropFl = new Set(fl.slice(0, Math.max(0, fl.length - 4)).map((o) => o.id));
      return { ...s, outbox: outbox.filter((o) => !dropFl.has(o.id)), lastAssessedWeek: a.week };
    }
    case 'removeFromOutbox':
      return { ...s, outbox: s.outbox.filter((o) => !a.ids.includes(o.id)) };
    case 'clearOutbox':
      return { ...s, outbox: [] };
    case 'wipe':
      return { ...INITIAL, hydrated: true };
  }
}

/** Cryptographically secure RNG for privacy noise on device. */
export const secureRng: Rng = () => {
  const buf = new Uint32Array(1);
  Crypto.getRandomValues(buf);
  return buf[0] / 4294967296;
};

interface Ctx {
  state: AppState;
  assessment: Assessment;
  dispatch: React.Dispatch<Action>;
  log: (event: SignalEvent) => void;
  loadDemoData: () => void;
}

const StoreContext = createContext<Ctx | null>(null);

export function StoreProvider({ children }: { children: React.ReactNode }) {
  const [state, dispatch] = useReducer(reducer, INITIAL);

  useEffect(() => {
    AsyncStorage.getItem(STORAGE_KEY)
      .then((raw) => dispatch({ type: 'hydrate', state: raw ? (JSON.parse(raw) as Partial<AppState>) : {} }))
      .catch(() => dispatch({ type: 'hydrate', state: {} }));
  }, []);

  useEffect(() => {
    if (!state.hydrated) return;
    const { hydrated: _h, ...persisted } = state;
    AsyncStorage.setItem(STORAGE_KEY, JSON.stringify(persisted)).catch(() => {});
  }, [state]);

  // Assessment is recomputed from local data whenever it changes. A stable
  // per-week seed keeps the suggestion from flickering between renders; the
  // privacy-critical randomness for outbound payloads uses `secureRng` below.
  const assessment = useMemo(
    () =>
      assess(
        { ...state, consent: NO_CONSENT },
        new Date(),
        mulberry32(Math.floor(Date.now() / (7 * 86_400_000))),
      ),
    [state.events, state.persona, state.model, state.bandit, state.lastOffered],
  );

  // Once per completed week: offer the chosen intervention and queue the
  // consented, privatised payloads.
  const queuedFor = useRef<string | null>(null);
  useEffect(() => {
    if (!state.hydrated || !state.onboarded || !assessment.week) return;
    const week = assessment.week.weekStart;
    if (state.lastAssessedWeek === week || queuedFor.current === week) return;
    queuedFor.current = week;

    const now = new Date();
    const outbound = assess(state, now, secureRng);
    const items: OutboxItem[] = [];
    if (outbound.trigger)
      items.push({ id: Crypto.randomUUID(), createdAt: now.toISOString(), kind: 'trigger', payload: outbound.trigger });
    if (outbound.federatedUpdate)
      items.push({
        id: Crypto.randomUUID(),
        createdAt: now.toISOString(),
        kind: 'federated_update',
        payload: outbound.federatedUpdate,
      });
    dispatch({ type: 'queue', items, week });

    if (assessment.intervention && !state.pending) {
      dispatch({
        type: 'offer',
        pending: {
          intervention: assessment.intervention,
          context: assessment.context,
          offeredAt: now.toISOString(),
          accepted: false,
        },
      });
    }
  }, [assessment, state]);

  // Upload consented triggers whenever some are queued. Retries after 5 minutes if offline or rate-limited.
  const uploading = useRef(false);
  const [retryTick, setRetryTick] = useReducer((n: number) => n + 1, 0);
  useEffect(() => {
    if (!state.hydrated || !state.consent.shareTriggers || uploading.current) return;
    if (!state.outbox.some((o) => o.kind === 'trigger')) return;
    uploading.current = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    uploadTriggers(state.outbox).then(({ done, retryLater }) => {
      uploading.current = false;
      if (done.length) dispatch({ type: 'removeFromOutbox', ids: done });
      if (retryLater) timer = setTimeout(setRetryTick, 5 * 60_000);
    });
    return () => clearTimeout(timer);
  }, [state.hydrated, state.consent.shareTriggers, state.outbox, retryTick]);

  const log = useCallback((event: SignalEvent) => dispatch({ type: 'log', event }), []);

  const loadDemoData = useCallback(() => {
    // Ten weeks of a student who was doing fine, then started to drift three weeks ago.
    const start = addDays(new Date(), -10 * 7);
    const events = simulateStudent(
      { persona: state.persona, disengageAtWeek: 7, weeks: 11 },
      start,
      mulberry32(Date.now() % 1_000_000),
    ).filter((e) => new Date(e.at).getTime() <= Date.now());
    dispatch({ type: 'loadDemo', events });
  }, [state.persona]);

  const value = useMemo(
    () => ({ state, assessment, dispatch, log, loadDemoData }),
    [state, assessment, log, loadDemoData],
  );
  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export function useStore(): Ctx {
  const ctx = useContext(StoreContext);
  if (!ctx) throw new Error('useStore must be used inside <StoreProvider>');
  return ctx;
}
