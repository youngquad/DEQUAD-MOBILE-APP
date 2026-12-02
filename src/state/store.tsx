/**
 * App state, persisted only to on-device storage.
 *
 * Nothing in here is sent anywhere. The only outbound payloads are the
 * privatised trigger and federated update produced by `assess()`, which are
 * placed in `outbox` for transparent review on the Privacy screen.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import * as Crypto from 'expo-crypto';
import React, { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useRef, useState } from 'react';
import { recordOutcome, type BanditContext, type BanditState } from '../core/bandit';
import { assess, NO_CONSENT, type Assessment, type Consent } from '../core/engine';
import type { Rng } from '../core/privacy';
import { mulberry32 } from '../core/privacy';
import { DEFAULT_MODEL, type RiskModel } from '../core/risk';
import { simulateStudent } from '../core/simulate';
import { addDays } from '../core/time';
import { newSession, step, type Session } from '../core/secagg/session';
import type { DeviceIdentity } from '../core/secagg/identity';
import { DEFAULT_CLIENT_POLICY } from '../core/secagg/protocol';
import {
  clearIdentity,
  credentialWallet,
  refillWallet,
  type WalletSummary,
  clearSecAgg,
  enrolDevice,
  http as secaggHttp,
  loadIdentity,
  loadSession,
  randomBytes,
  saveSession,
  type EnrolResult,
} from './secaggClient';
import {
  AUTHORITY_PK,
  fetchModel,
  TRIGGER_ENDPOINT,
  uploadModelUpdates,
  uploadTriggers,
  type Aggregation,
  type UploadResult,
} from './upload';
import { DEFAULT_DP, type DpConfig } from '../core/federated';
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
  /** DP policy for model updates (server-provided, never weaker than the built-in default). */
  dp: DpConfig;
  /** Highest model version this device has already contributed an update for (one update per version). */
  flContributedVersion: number;
  /** How the server combines model updates: 'secure' means it only ever sees a group's total. */
  aggregation: Aggregation;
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
  dp: DEFAULT_DP,
  flContributedVersion: 0,
  aggregation: 'plain',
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
  | { type: 'setModel'; model: RiskModel; dp: DpConfig; aggregation: Aggregation }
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
      // At most one model update per model version from each device, so no
      // single student can weigh more than once in a federated round.
      const fresh = a.items.filter(
        (o) => o.kind !== 'federated_update' || (o.payload as FederatedUpdate).modelVersion > s.flContributedVersion,
      );
      const contributed = fresh
        .filter((o) => o.kind === 'federated_update')
        .reduce((v, o) => Math.max(v, (o.payload as FederatedUpdate).modelVersion), s.flContributedVersion);
      return { ...s, outbox: [...s.outbox, ...fresh], lastAssessedWeek: a.week, flContributedVersion: contributed };
    }
    case 'setModel': {
      if (a.model.version <= s.model.version) return { ...s, dp: a.dp, aggregation: a.aggregation };
      // Updates computed against the old model would be rejected as stale; drop them.
      const outbox = s.outbox.filter(
        (o) => o.kind !== 'federated_update' || (o.payload as FederatedUpdate).modelVersion >= a.model.version,
      );
      return { ...s, model: a.model, dp: a.dp, aggregation: a.aggregation, outbox };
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
  /** Progress of the current secure aggregation round, for the privacy screen. */
  secaggStatus: string | null;
  /** Signed rounds: this device's certificate, if enrolled. */
  identity: DeviceIdentity | null;
  /** Signed rounds: how many anonymous round credentials this device holds. */
  wallet: WalletSummary | null;
  enrol: (code: string) => Promise<EnrolResult>;
  /** "Delete everything": app data, round secrets and the device identity. */
  wipeAll: () => void;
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

  // Keep the shared model current: on start, every 6 hours, and whenever the server says ours is stale.
  const [modelTick, refreshModel] = useReducer((n: number) => n + 1, 0);
  useEffect(() => {
    if (!state.hydrated || !TRIGGER_ENDPOINT) return;
    let cancelled = false;
    fetchModel().then((r) => {
      if (r && !cancelled) dispatch({ type: 'setModel', model: r.model, dp: r.dp, aggregation: r.aggregation });
    });
    const timer = setInterval(refreshModel, 6 * 3_600_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [state.hydrated, modelTick]);

  // Upload consented payloads whenever some are queued. Retries after 5 minutes if offline or rate-limited.
  const uploading = useRef(false);
  const [retryTick, setRetryTick] = useReducer((n: number) => n + 1, 0);
  useEffect(() => {
    if (!state.hydrated || uploading.current) return;
    const jobs: Promise<UploadResult>[] = [];
    if (state.consent.shareTriggers && state.outbox.some((o) => o.kind === 'trigger')) jobs.push(uploadTriggers(state.outbox));
    if (
      state.consent.federatedLearning &&
      state.aggregation === 'plain' &&
      !AUTHORITY_PK && // built for signed secure aggregation: never fall back to sending a single update
      state.outbox.some((o) => o.kind === 'federated_update')
    )
      jobs.push(uploadModelUpdates(state.outbox));
    if (jobs.length === 0) return;
    uploading.current = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    Promise.all(jobs).then((results) => {
      uploading.current = false;
      const done = results.flatMap((r) => r.done);
      if (done.length) dispatch({ type: 'removeFromOutbox', ids: done });
      if (results.some((r) => r.modelStale)) refreshModel();
      if (results.some((r) => r.retryLater)) timer = setTimeout(setRetryTick, 5 * 60_000);
    });
    return () => clearTimeout(timer);
  }, [state.hydrated, state.consent.shareTriggers, state.consent.federatedLearning, state.aggregation, state.outbox, retryTick]);

  // Secure aggregation: while the app is open, take part in a round with the queued update.
  // Runs are chained so two loops never drive the same session at once.
  const [secaggStatus, setSecaggStatus] = useState<string | null>(null);
  const [identity, setIdentity] = useState<DeviceIdentity | null>(null);
  const [wallet, setWallet] = useState<WalletSummary | null>(null);
  const refreshWallet = useCallback((id: DeviceIdentity) => {
    refillWallet(id).then(setWallet, () => {});
  }, []);
  useEffect(() => {
    loadIdentity().then(setIdentity);
  }, []);
  // Keep a few days of anonymous credentials in hand. Ask while the app is open,
  // not just before a round, so the time of asking says nothing about which round follows.
  useEffect(() => {
    if (!identity) {
      setWallet(null);
      return;
    }
    let cancelled = false;
    const top = () => refillWallet(identity).then((w) => !cancelled && setWallet(w), () => {});
    top();
    const timer = setInterval(top, 6 * 60 * 60_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [identity]);
  const enrol = useCallback(async (code: string) => {
    const r = await enrolDevice(code);
    if (r.ok) setIdentity(r.identity);
    return r;
  }, []);
  const wipeAll = useCallback(() => {
    clearIdentity().catch(() => {});
    setIdentity(null);
    dispatch({ type: 'wipe' });
  }, []);
  const policy = useMemo(() => ({ ...DEFAULT_CLIENT_POLICY, authorityPk: AUTHORITY_PK ?? undefined }), []);
  const secaggChain = useRef<Promise<void>>(Promise.resolve());
  const flItem = state.outbox.find((o) => o.kind === 'federated_update');
  const secureActive =
    state.hydrated && !!TRIGGER_ENDPOINT && state.aggregation === 'secure' && state.consent.federatedLearning && !!flItem;
  useEffect(() => {
    if (!secureActive || !flItem) {
      // Keep the last message (e.g. "combined") after a round; clear it if secure aggregation no longer applies.
      if (!state.consent.federatedLearning || state.aggregation !== 'secure') setSecaggStatus(null);
      return;
    }
    const item = flItem;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let wake: (() => void) | undefined;
    const run = async () => {
      let session: Session | null = await loadSession();
      if (!session || session.outboxId !== item.id) session = newSession(item.id);
      while (!cancelled) {
        const r = await step(secaggHttp, session, item.payload as FederatedUpdate, randomBytes, policy, identity ? credentialWallet : undefined);
        setSecaggStatus(r.status);
        // Joining spent a credential: refresh the count shown (and top up if it's running low).
        if (identity && r.kind === 'continue' && r.status === 'Joined a round') refreshWallet(identity);
        if (r.kind === 'continue') {
          session = r.session;
          await saveSession(session); // persist before waiting, even if this loop is being stopped
          if (r.waitMs > 0 && !cancelled)
            await new Promise<void>((res) => {
              wake = res;
              timer = setTimeout(res, r.waitMs);
            });
          continue;
        }
        await saveSession(null);
        dispatch({ type: 'removeFromOutbox', ids: [item.id] });
        if (r.kind === 'stale') refreshModel();
        return;
      }
    };
    secaggChain.current = secaggChain.current.then(run).catch(() => {});
    return () => {
      cancelled = true;
      clearTimeout(timer);
      wake?.();
    };
  }, [secureActive, flItem?.id, identity]);

  // Withdrawn consent (or "Delete everything"): forget any round secrets.
  useEffect(() => {
    if (state.hydrated && !state.consent.federatedLearning) clearSecAgg().catch(() => {});
  }, [state.hydrated, state.consent.federatedLearning]);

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
    () => ({ state, assessment, dispatch, log, loadDemoData, secaggStatus, identity, wallet, enrol, wipeAll }),
    [state, assessment, log, loadDemoData, secaggStatus, identity, wallet, enrol, wipeAll],
  );
  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export function useStore(): Ctx {
  const ctx = useContext(StoreContext);
  if (!ctx) throw new Error('useStore must be used inside <StoreProvider>');
  return ctx;
}
