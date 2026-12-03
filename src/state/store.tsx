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
import { assess, examplesFor, NO_CONSENT, type Assessment, type Consent } from '../core/engine';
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
  finishSignIn,
  SIGN_IN_AVAILABLE,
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
import { auditContribution, type AuditContribution } from '../core/audit';
import { LOG_TRUST } from './transparency';
import { DEFAULT_BUDGET, emptyLedger, fits, record, updateRatio, type Ledger, type LedgerEvent } from '../core/ledger';

/**
 * Cap on total privacy loss (ε, δ = 1e-6) over the ledger's rolling window. Set per deployment by the DPIA,
 * at build time; the server can't change it.
 */
/** A build may set a lower budget than the default, never a higher one. */
export const PRIVACY_BUDGET = Math.min(DEFAULT_BUDGET, Number(process.env.EXPO_PUBLIC_PRIVACY_BUDGET) > 0 ? Number(process.env.EXPO_PUBLIC_PRIVACY_BUDGET) : DEFAULT_BUDGET);

/** The privacy cost of sending an outbox item. */
export function ledgerEventFor(item: OutboxItem): LedgerEvent {
  if (item.kind === 'trigger') return { kind: 'trigger', at: item.createdAt, epsilon: (item.payload as NudgeTrigger).epsilon };
  if (item.kind === 'fairness_eval')
    return { kind: 'fairness_audit', at: item.createdAt, sensitivityOverSigma: (item.payload as AuditContribution).sensitivityOverSigma };
  return { kind: 'model_update', at: item.createdAt, sensitivityOverSigma: updateRatio((item.payload as FederatedUpdate).noiseMultiplier) };
}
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
  kind: 'trigger' | 'federated_update' | 'fairness_eval';
  payload: NudgeTrigger | FederatedUpdate | AuditContribution;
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
  /** Highest candidate version this device has queued a fairness-audit contribution for. */
  auditedVersion: number;
  /** How the server combines model updates: 'secure' means it only ever sees a group's total. */
  aggregation: Aggregation;
  /** Every privatised payload this phone has released, for privacy accounting. */
  ledger: Ledger;
  /** What the budget most recently held back, if anything. */
  budgetHeldBack: { at: string; kinds: OutboxItem['kind'][] } | null;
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
  auditedVersion: 0,
  aggregation: 'plain',
  ledger: emptyLedger(),
  budgetHeldBack: null,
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
  | { type: 'queue'; items: OutboxItem[]; week?: string }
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
          ((o.kind === 'federated_update' || o.kind === 'fairness_eval') && a.consent.federatedLearning),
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
      // Likewise at most one fairness-audit contribution per candidate.
      const fresh = a.items.filter((o) =>
        o.kind === 'federated_update'
          ? (o.payload as FederatedUpdate).modelVersion > s.flContributedVersion
          : o.kind === 'fairness_eval'
            ? (o.payload as AuditContribution).modelVersion > (s.auditedVersion ?? 0)
            : true,
      );
      // The privacy budget decides, in order (triggers first), what may actually be released.
      let ledger = s.ledger ?? emptyLedger();
      const allowed: OutboxItem[] = [];
      const heldBack: OutboxItem['kind'][] = [];
      for (const o of fresh) {
        const ev = ledgerEventFor(o);
        const now = new Date(o.createdAt);
        if (fits(ledger, [ev], now, PRIVACY_BUDGET)) {
          ledger = record(ledger, [ev], now);
          allowed.push(o);
        } else heldBack.push(o.kind);
      }
      const contributed = allowed
        .filter((o) => o.kind === 'federated_update')
        .reduce((v, o) => Math.max(v, (o.payload as FederatedUpdate).modelVersion), s.flContributedVersion);
      return {
        ...s,
        outbox: [...s.outbox, ...allowed],
        lastAssessedWeek: a.week ?? s.lastAssessedWeek,
        flContributedVersion: contributed,
        auditedVersion: allowed
          .filter((o) => o.kind === 'fairness_eval')
          .reduce((v, o) => Math.max(v, (o.payload as AuditContribution).modelVersion), s.auditedVersion ?? 0),
        ledger,
        budgetHeldBack: heldBack.length ? { at: new Date().toISOString(), kinds: heldBack } : s.budgetHeldBack,
      };
    }
    case 'setModel': {
      if (a.model.version <= s.model.version) return { ...s, dp: a.dp, aggregation: a.aggregation };
      // Updates computed against the old model would be rejected as stale; drop them.
      const outbox = s.outbox.filter((o) =>
        o.kind === 'federated_update'
          ? (o.payload as FederatedUpdate).modelVersion >= a.model.version
          : o.kind === 'fairness_eval'
            ? (o.payload as AuditContribution).activeVersion >= a.model.version
            : true,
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
  /** False until the stored sign-in has been checked. */
  identityReady: boolean;
  /**
   * Only signed-in students get into the app. Development builds with no enrolment service configured skip
   * sign-in so the app can be tried on its own; release builds never do.
   */
  signedIn: boolean;
  /** Check an emailed sign-in code; on success the student is signed in on this phone. */
  signIn: (email: string, code: string) => Promise<EnrolResult>;
  /** "Delete everything" (also used to sign out): app data, round secrets and the sign-in. */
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

  // A candidate the server is auditing: score it (and the current model) on this device's own labelled
  // weeks and queue the counts for an audit round. Once per candidate, and only if the budget allows.
  const [auditModel, setAuditModel] = useState<RiskModel | null>(null);
  useEffect(() => {
    if (!state.hydrated || !auditModel || !state.consent.federatedLearning || state.aggregation !== 'secure') return;
    if (auditModel.version <= (state.auditedVersion ?? 0) || state.model.version >= auditModel.version) return;
    const now = new Date();
    const c = auditContribution(state.model, auditModel, examplesFor(state, now), state.persona);
    if (!c) return;
    dispatch({ type: 'queue', items: [{ id: Crypto.randomUUID(), createdAt: now.toISOString(), kind: 'fairness_eval', payload: c }] });
  }, [state.hydrated, auditModel, state.consent.federatedLearning, state.aggregation, state.auditedVersion, state.model.version]);

  // Keep the shared model current: on start, every 6 hours, and whenever the server says ours is stale.
  const [modelTick, refreshModel] = useReducer((n: number) => n + 1, 0);
  useEffect(() => {
    if (!state.hydrated || !TRIGGER_ENDPOINT) return;
    let cancelled = false;
    fetchModel().then((r) => {
      if (!r || cancelled) return;
      dispatch({ type: 'setModel', model: r.model, dp: r.dp, aggregation: r.aggregation });
      setAuditModel(r.audit);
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
  const [identityReady, setIdentityReady] = useState(false);
  useEffect(() => {
    loadIdentity().then((id) => {
      setIdentity(id);
      setIdentityReady(true);
    });
  }, []);
  // A certificate lasts a term. Once it expires the student must sign in again, even if the app stays open.
  useEffect(() => {
    if (!identity) return;
    const ms = Date.parse(`${identity.cert.notAfter}T23:59:59Z`) - Date.now();
    const timer = setTimeout(() => setIdentity(null), Math.max(0, Math.min(ms, 2 ** 31 - 1)));
    return () => clearTimeout(timer);
  }, [identity]);
  const signedIn = identity !== null || (!SIGN_IN_AVAILABLE && __DEV__);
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
  const signIn = useCallback(async (email: string, code: string) => {
    const r = await finishSignIn(email, code);
    if (r.ok) setIdentity(r.identity);
    return r;
  }, []);
  const wipeAll = useCallback(() => {
    clearIdentity().catch(() => {});
    setIdentity(null);
    dispatch({ type: 'wipe' });
  }, []);
  const policy = useMemo(
    () => ({ ...DEFAULT_CLIENT_POLICY, authorityPk: AUTHORITY_PK ?? undefined, logTrust: LOG_TRUST ?? undefined }),
    [],
  );
  const secaggChain = useRef<Promise<void>>(Promise.resolve());
  // An audit contribution goes first: while a candidate is being audited, the server runs no training rounds.
  const flItem = state.outbox.find((o) => o.kind === 'fairness_eval') ?? state.outbox.find((o) => o.kind === 'federated_update');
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
        const r = await step(
          secaggHttp,
          session,
          item.payload as FederatedUpdate | AuditContribution,
          randomBytes,
          policy,
          identity ? credentialWallet : undefined,
        );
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
    () => ({ state, assessment, dispatch, log, loadDemoData, secaggStatus, identity, wallet, identityReady, signedIn, signIn, wipeAll }),
    [state, assessment, log, loadDemoData, secaggStatus, identity, wallet, identityReady, signedIn, signIn, wipeAll],
  );
  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export function useStore(): Ctx {
  const ctx = useContext(StoreContext);
  if (!ctx) throw new Error('useStore must be used inside <StoreProvider>');
  return ctx;
}
