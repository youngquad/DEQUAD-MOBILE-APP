/**
 * The phone's side of a secure aggregation round, as a resumable state machine.
 *
 * `step` does one network exchange and returns the next session to persist,
 * how long to wait, and a short status for the UI. The app calls it again
 * after the wait, so a round survives the app being backgrounded or restarted
 * (as long as the phone comes back before the phase deadline; if it doesn't,
 * the round carries on without it and the update is retried in a later round).
 *
 * Platform-free: networking and randomness are injected, so the same code is
 * exercised against the real server in tests.
 */
import type { FederatedUpdate } from '../types';
import type { RandomBytes } from './crypto';
import type { RoundCredential } from './tokens';
import {
  advertise,
  consistencyCheck,
  maskedInput,
  shareKeys,
  unmask,
  DEFAULT_CLIENT_POLICY,
  type ClientPolicy,
  type ClientState,
  type ConsistencyProof,
} from './protocol';

export interface HttpResult {
  status: number;
  body: any;
}
/**
 * Where the phone keeps its anonymous credentials. `take` must REMOVE the
 * credential it returns (and persist that), so a credential is never shown in
 * two rounds: showing it twice would link them.
 */
export interface CredentialWallet {
  take(epoch: string, slot: number): Promise<RoundCredential | undefined> | RoundCredential | undefined;
}

/** Resolve to null on a network error. `token` goes in the `x-round-token` header. */
export interface Http {
  get(path: string, token?: string): Promise<HttpResult | null>;
  post(path: string, body: unknown, token?: string): Promise<HttpResult | null>;
}

export interface Session {
  /** The outbox item (noised update) this session is trying to contribute. */
  outboxId: string;
  attempts: number;
  roundId?: string;
  token?: string;
  client?: ClientState;
  /** A message computed and saved but not yet acknowledged by the server. */
  outgoing?: { path: string; body: unknown };
}

export type StepResult =
  | { kind: 'continue'; session: Session; waitMs: number; status: string }
  /** Our part is finished: remove the update from the outbox. */
  | { kind: 'done'; status: string }
  /** Give up on this update. */
  | { kind: 'drop'; status: string }
  /** The server has moved to a newer model: refresh it; this update is obsolete. */
  | { kind: 'stale'; status: string };

export const MAX_ATTEMPTS = 3;
export const WAIT = { now: 0, poll: 15_000, retry: 60_000, idle: 15 * 60_000 };

export function newSession(outboxId: string): Session {
  return { outboxId, attempts: 0 };
}

const goOn = (session: Session, waitMs: number, status: string): StepResult => ({ kind: 'continue', session, waitMs, status });

export async function step(
  http: Http,
  session: Session,
  update: FederatedUpdate,
  randomBytes: RandomBytes,
  policy: ClientPolicy = DEFAULT_CLIENT_POLICY,
  /** Required when `policy.authorityPk` is set (signed rounds). */
  wallet?: CredentialWallet,
): Promise<StepResult> {
  /** This round is over for us without a result; try a fresh round later (a failed round reveals nothing). */
  const restart = (status: string): StepResult =>
    session.attempts + 1 >= MAX_ATTEMPTS
      ? { kind: 'drop', status: `${status}. Gave up after ${MAX_ATTEMPTS} rounds.` }
      : goOn({ outboxId: session.outboxId, attempts: session.attempts + 1 }, WAIT.retry, status);

  // 1. Deliver anything already computed.
  if (session.outgoing) {
    const r = await http.post(session.outgoing.path, session.outgoing.body, session.token);
    if (!r) return goOn(session, WAIT.retry, 'Offline; will retry');
    if (r.status === 201 || r.status === 409) {
      const next = { ...session, outgoing: undefined };
      return next.client?.phase === 'unmasked'
        ? { kind: 'done', status: 'Your update was combined with other devices’ updates' }
        : goOn(next, WAIT.now, 'Sent');
    }
    if (r.status === 404 || r.status === 410) return restart('The round ended without this device');
    if (r.status === 422) return restart('The server refused a message');
    return goOn(session, WAIT.retry, 'Server busy; will retry');
  }

  // 2. Join a round.
  if (!session.roundId || !session.client) {
    const r = await http.get('/v1/secagg/round');
    if (!r || r.status !== 200) return goOn(session, WAIT.retry, 'Server unreachable; will retry');
    const round = r.body?.round as
      | { id: string; phase: string; modelVersion: number; dim: number; signed?: boolean; epoch?: string; slot?: number; secondsLeft: number }
      | null;
    if (!round) return goOn(session, WAIT.idle, 'No round open right now');
    if (round.modelVersion > update.modelVersion) return { kind: 'stale', status: 'A newer model is available' };
    if (round.modelVersion < update.modelVersion) return goOn(session, WAIT.idle, 'Waiting for the server to catch up');
    if (round.dim !== update.delta.length) return { kind: 'drop', status: 'Model shape mismatch' };
    // A phone built for the malicious-server model never accepts a downgrade to unsigned rounds.
    if (policy.authorityPk && !round.signed) return goOn(session, WAIT.idle, 'Waiting for a signed round');
    if (round.signed && !policy.authorityPk) return goOn(session, WAIT.idle, 'This app version can’t join signed rounds');
    if (round.signed && !wallet) return goOn(session, WAIT.idle, 'Enrol this device to take part');
    if (round.phase !== 'advertise') return goOn(session, WAIT.retry, 'A round is in progress; waiting for the next one');
    let credential: RoundCredential | undefined;
    if (round.signed) {
      if (typeof round.epoch !== 'string' || !Number.isInteger(round.slot)) return goOn(session, WAIT.retry, 'Server sent an invalid round');
      // Taken out of the wallet now, before anything is sent: a credential is shown at most once.
      credential = await wallet!.take(round.epoch, round.slot!);
      if (!credential) return goOn(session, WAIT.idle, 'No credential for this round; will join a later one');
    }
    const a = advertise(round.id, round.dim, randomBytes, credential);
    const j = await http.post(`/v1/secagg/rounds/${round.id}/advertise`, a.message);
    if (!j || j.status !== 201) return goOn(session, WAIT.retry, 'Could not join; will retry');
    a.state.index = j.body.index;
    return goOn({ ...session, roundId: round.id, token: j.body.token, client: a.state }, WAIT.now, 'Joined a round');
  }

  // 3. Advance through the protocol.
  const base = `/v1/secagg/rounds/${session.roundId}`;
  const fetchPhase = async (path: string, waiting: string) => {
    const r = await http.get(`${base}/${path}`, session.token);
    if (!r) return { wait: goOn(session, WAIT.retry, 'Offline; will retry') };
    if (r.status === 425) return { wait: goOn(session, WAIT.poll, waiting) };
    if (r.status === 404 || r.status === 410) return { wait: restart('The round ended without this device') };
    if (r.status !== 200) return { wait: goOn(session, WAIT.retry, 'Server busy; will retry') };
    return { body: r.body };
  };
  const send = (client: ClientState, path: string, body: unknown, status: string) =>
    goOn({ ...session, client, outgoing: { path: `${base}/${path}`, body } }, WAIT.now, status);

  const client = session.client;
  try {
    switch (client.phase) {
      case 'advertised': {
        const r = await fetchPhase('roster', 'Waiting for other devices to join');
        if (r.wait) return r.wait;
        const s = shareKeys(client, r.body, randomBytes, policy);
        return send(s.state, 'shares', s.message, 'Sharing keys');
      }
      case 'shared': {
        const r = await fetchPhase('inbox', 'Waiting for other devices to share keys');
        if (r.wait) return r.wait;
        const m = maskedInput(client, r.body, update.delta);
        return send(m.state, 'masked', m.message, 'Sending masked update');
      }
      case 'masked': {
        const r = await fetchPhase('survivors', 'Waiting for other devices’ updates');
        if (r.wait) return r.wait;
        if (client.signed) {
          if (!client.signerKey) throw new Error('credential key missing');
          const c = consistencyCheck(client, r.body.u3, { secretKey: client.signerKey });
          return send(c.state, 'consistency', c.message, 'Confirming who is still in the round');
        }
        const u = unmask(client, r.body.u3);
        return send(u.state, 'unmask', u.message, 'Helping to unmask the total');
      }
      case 'checked': {
        const r = await fetchPhase('consistency', 'Waiting for other devices to confirm');
        if (r.wait) return r.wait;
        const proof = r.body as ConsistencyProof;
        const u = unmask(client, proof.u3, proof);
        return send(u.state, 'unmask', u.message, 'Helping to unmask the total');
      }
      case 'unmasked':
        return { kind: 'done', status: 'Your update was combined with other devices’ updates' };
    }
  } catch (e) {
    // The protocol refused something (unsafe roster, bad share, too few devices): leave this round.
    return restart(`Left the round: ${(e as Error).message}`);
  }
}
