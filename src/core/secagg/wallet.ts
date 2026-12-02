/**
 * The phone's store of anonymous round credentials, and how it is refilled.
 * Platform-free: storage, networking and randomness are injected.
 */
import type { RandomBytes } from './crypto';
import type { DeviceIdentity } from './identity';
import type { HttpResult } from './session';
import {
  blindRequest,
  epochOf,
  finishCredential,
  signTokenRequest,
  upcomingSlots,
  type PendingCredential,
  type RoundCredential,
  type TokenResponse,
} from './tokens';

export interface Wallet {
  credentials: RoundCredential[];
  /** "epoch|slot" pairs already asked for. The authority serves each once, so never ask twice. */
  requested: string[];
}

export const emptyWallet = (): Wallet => ({ credentials: [], requested: [] });
/** Refill when fewer than this many days (today included) are covered. */
export const REFILL_BELOW_DAYS = 3;

const key = (epoch: string, slot: number) => `${epoch}|${slot}`;

/** Drop anything for days that have passed. */
export function prune(w: Wallet, now: Date): Wallet {
  const today = epochOf(now);
  return {
    credentials: w.credentials.filter((c) => c.token.epoch >= today),
    requested: w.requested.filter((k) => k.slice(0, 10) >= today),
  };
}

export function daysCovered(w: Wallet, now: Date): number {
  return new Set(prune(w, now).requested.map((k) => k.slice(0, 10))).size;
}

export const needsRefill = (w: Wallet, now: Date) => daysCovered(w, now) < REFILL_BELOW_DAYS;

/** Remove and return the credential for (epoch, slot), if held. */
export function take(w: Wallet, epoch: string, slot: number): { credential?: RoundCredential; wallet: Wallet } {
  const i = w.credentials.findIndex((c) => c.token.epoch === epoch && c.token.slot === slot);
  if (i < 0) return { wallet: w };
  return { credential: w.credentials[i], wallet: { ...w, credentials: w.credentials.filter((_, j) => j !== i) } };
}

export interface RefillDeps {
  post(path: string, body: unknown): Promise<HttpResult | null>;
  identity: DeviceIdentity;
  authorityPk: string;
  randomBytes: RandomBytes;
  now: Date;
  /** Days ahead (after today) to ask for; defaults to TOKEN_DAYS_AHEAD. */
  days?: number;
  /** Called between credentials so a slow phone can keep its UI responsive. */
  yieldTo?: () => Promise<void>;
}

/**
 * Ask the authority for every upcoming slot not yet asked for. Slots the
 * request covered are marked as requested even if the authority declined
 * them (it already served them), so they aren't asked for again.
 */
export async function refill(w: Wallet, d: RefillDeps): Promise<{ wallet: Wallet; added: number; error?: string }> {
  const wallet = prune(w, d.now);
  const asked = new Set(wallet.requested);
  const wanted = upcomingSlots(d.now, d.days).filter((s) => !asked.has(key(s.epoch, s.slot)));
  if (!wanted.length) return { wallet, added: 0 };
  const pending = new Map<string, PendingCredential>();
  for (const s of wanted) pending.set(key(s.epoch, s.slot), blindRequest(s.epoch, s.slot, d.randomBytes));
  const body = signTokenRequest(
    d.identity,
    [...pending.values()].map((p) => p.request),
    d.now,
  );
  const r = await d.post('/v1/tokens', body);
  if (!r) return { wallet, added: 0, error: 'offline' };
  if (r.status !== 200) return { wallet, added: 0, error: r.body?.error ?? `HTTP ${r.status}` };
  const res = r.body as TokenResponse;
  const keys = new Map((res.epochKeys ?? []).map((k) => [key(k.epoch, k.slot), k]));
  const credentials = [...wallet.credentials];
  let bad = 0;
  for (const t of res.tokens ?? []) {
    const p = pending.get(key(t.epoch, t.slot));
    const k = keys.get(key(t.epoch, t.slot));
    if (!p || !k) {
      bad++;
      continue;
    }
    try {
      credentials.push(finishCredential(p, t.blindSig, k, d.authorityPk));
    } catch {
      bad++;
    }
    if (d.yieldTo) await d.yieldTo();
  }
  return {
    wallet: { credentials, requested: [...wallet.requested, ...pending.keys()] },
    added: credentials.length - wallet.credentials.length,
    error: bad ? `${bad} credential(s) from the authority were invalid` : undefined,
  };
}
