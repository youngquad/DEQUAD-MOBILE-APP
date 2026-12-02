/**
 * Secure aggregation (Bonawitz et al., CCS 2017, honest-but-curious variant).
 *
 * The server learns the SUM of the clients' vectors and nothing about any one
 * of them, and the round still completes if some clients drop out, as long as
 * at least `threshold` stay to the end.
 *
 *   1. advertise   each client sends two X25519 public keys (c: encryption, s: masking)
 *   2. shareKeys   each client Shamir-splits its masking secret s_sk and a fresh
 *                  self-mask seed b, and sends one encrypted share pair to every peer
 *   3. maskedInput y_u = x_u + PRG(b_u) + Σ_v ±PRG(agree(s_u, s_v))   (mod 2^32)
 *                  Pairwise masks cancel in the sum; the self mask hides x_u
 *                  even if the server later learns s_u of a dropped-out client.
 *   4. unmask      for each peer that sent y, reveal its b share; for each peer that
 *                  dropped out after step 2, reveal its s_sk share. Never both.
 *
 * Signed mode (malicious server): pass `policy.authorityPk`. Then every advert
 * must carry an anonymous round credential (tokens.ts: a blind signature from
 * the enrolment authority, valid for this round's slot only) and a signature
 * over the round's keys by the credential's throwaway key, the threshold must
 * exceed 2n/3, and before step 4
 * each client signs the survivor set U3 (`consistencyCheck`) and only unmasks
 * once it holds valid signatures from at least `threshold` roster members on
 * the SAME U3. A server that tells different clients different survivor sets,
 * or invents participants, can then no longer obtain both shares of anyone.
 *
 * All wire formats are JSON-friendly (hex strings, numbers). State is a plain
 * object so the phone can persist it between phases.
 */
import { combine, MAX_SHARES, split, type Share } from './shamir';
import type { LogTrust } from '../transparency/log';
import {
  aadFor,
  agree,
  bytesToHex,
  hexToBytes,
  keyPair,
  open,
  prg,
  publicKeyOf,
  seal,
  type RandomBytes,
} from './crypto';
import { addInto, encode } from './encoding';
import { signAdvert, signConsistency, verifyAdvert, verifyConsistency } from './identity';
import { verifyEpochKey, verifyTokens, type EpochKeyStatement, type RoundCredential, type RoundToken } from './tokens';

// ---- Wire formats ----------------------------------------------------------

export interface AdvertiseMessage {
  cPk: string;
  sPk: string;
  /** Signed mode only: an anonymous credential for this round, the slot's key, and a signature over (roundId, cPk, sPk). */
  token?: RoundToken;
  epochKey?: EpochKeyStatement;
  sig?: string;
}
export interface RosterEntry extends AdvertiseMessage {
  index: number;
}
export interface Roster {
  /** Signed mode: the authority's key for this round's slot; every token must verify under it. */
  epochKey?: EpochKeyStatement;
  threshold: number;
  clients: RosterEntry[];
}
export interface ShareKeysMessage {
  shares: { to: number; ct: string }[];
}
export interface Inbox {
  /** Clients that completed step 2. */
  u2: number[];
  shares: { from: number; ct: string }[];
}
export interface MaskedInputMessage {
  masked: number[];
}
export interface ConsistencyMessage {
  /** Signature over (roundId, U3). */
  sig: string;
}
export interface ConsistencyProof {
  u3: number[];
  signatures: { index: number; sig: string }[];
}
export interface UnmaskMessage {
  /** Shares of the self-mask seed b of clients that sent a masked input. */
  bShares: { of: number; share: string }[];
  /** Shares of the masking secret s_sk of clients that dropped out after step 2. */
  sShares: { of: number; share: string }[];
}

// ---- Client ---------------------------------------------------------------

export interface ClientState {
  roundId: string;
  dim: number;
  index: number | null;
  cSk: string;
  sSk: string;
  phase: 'advertised' | 'shared' | 'masked' | 'checked' | 'unmasked';
  /** Signed mode: the roster was authenticated and a consistency check is required before unmasking. */
  signed?: boolean;
  /** Signed mode: the one survivor set this client has signed. */
  checkedFor?: number[];
  /** Signed mode: the slot key this client's own credential was issued under. */
  epochKey?: EpochKeyStatement;
  /** Signed mode: the credential's throwaway signing key, used once more for the consistency check. */
  signerKey?: string;
  threshold?: number;
  roster?: RosterEntry[];
  u2?: number[];
  /** Decrypted shares this client holds: of client `of`, (s share, b share). Includes its own. */
  held?: { of: number; s: string; b: string }[];
  /** Self-mask seed: kept only between steps 2 and 3, then forgotten. */
  bSeed?: string;
  /** The survivor set this client revealed for; it will never reveal for a different one. */
  revealedFor?: number[];
}

export interface ClientPolicy {
  /** Refuse rounds smaller than this: a sum over very few people protects nobody. */
  minClients: number;
  /** Enrolment authority's Ed25519 public key (hex). Set it to require signed rounds (malicious-server model). */
  authorityPk?: string;
  /** Clock for certificate expiry checks. */
  now?: Date;
  /** Transparency log trust: signed rounds then need proof that the round's slot key is publicly logged. */
  logTrust?: LogTrust;
}

export const DEFAULT_CLIENT_POLICY: ClientPolicy = { minClients: 10 };

/** Signed mode needs t > 2n/3 so two different survivor stories can't both collect t signatures. */
export const signedThreshold = (n: number) => Math.floor((2 * n) / 3) + 1;
export const plainThreshold = (n: number) => Math.floor(n / 2) + 1;

const sortedUnique = (xs: number[]) => [...new Set(xs)].sort((a, b) => a - b);
const sameSet = (a: number[], b: number[]) => {
  const x = sortedUnique(a);
  const y = sortedUnique(b);
  return x.length === y.length && x.every((v, i) => v === y[i]);
};

/** Step 1. Generate this round's key pairs. Send `message`; store `state` (it holds secrets). */
export function advertise(roundId: string, dim: number, randomBytes: RandomBytes, credential?: RoundCredential) {
  const c = keyPair(randomBytes);
  const s = keyPair(randomBytes);
  const state: ClientState = {
    roundId,
    dim,
    index: null,
    cSk: bytesToHex(c.secretKey),
    sSk: bytesToHex(s.secretKey),
    phase: 'advertised',
  };
  const message: AdvertiseMessage = { cPk: bytesToHex(c.publicKey), sPk: bytesToHex(s.publicKey) };
  if (credential) {
    message.token = credential.token;
    message.epochKey = credential.epochKey;
    message.sig = signAdvert(credential.secretKey, roundId, message.cPk, message.sPk);
    state.epochKey = credential.epochKey;
    state.signerKey = credential.secretKey;
  }
  return { state, message };
}

function sharePlaintext(from: number, to: number, s: Uint8Array, b: Uint8Array) {
  const p = new Uint8Array(2 + s.length + b.length);
  p[0] = from;
  p[1] = to;
  p.set(s, 2);
  p.set(b, 2 + s.length);
  return p;
}

/** Step 2. Check the roster, then send every peer an encrypted share of s_sk and of a fresh self-mask seed. */
export function shareKeys(
  state: ClientState,
  roster: Roster,
  randomBytes: RandomBytes,
  policy: ClientPolicy = DEFAULT_CLIENT_POLICY,
): { state: ClientState; message: ShareKeysMessage } {
  if (state.phase !== 'advertised' || state.index === null) throw new Error('not ready to share keys');
  const n = roster.clients.length;
  const t = roster.threshold;
  if (n > MAX_SHARES) throw new Error('round too large');
  if (n < policy.minClients) throw new Error(`round has ${n} clients; minimum is ${policy.minClients}`);
  // t > n/2 stops the server from completing a round with only a minority, and means
  // a coalition of fewer than half the clients cannot reconstruct anyone's secrets.
  if (!Number.isInteger(t) || t <= n / 2 || t > n) throw new Error('unsafe threshold');
  const signed = !!policy.authorityPk;
  if (signed) {
    if (t < signedThreshold(n)) throw new Error('unsafe threshold for a signed round');
    // The round's slot key must be the authority's, and the one our own credential came from
    // (so a misbehaving authority can't put us in a round of specially keyed tokens).
    const k = roster.epochKey;
    if (!verifyEpochKey(k, policy.authorityPk!)) throw new Error('round has no valid authority key');
    const mine = state.epochKey;
    if (!mine || k.pk !== mine.pk || k.epoch !== mine.epoch || k.slot !== mine.slot)
      throw new Error('round key differs from my credential’s');
    if (roster.clients.some((c) => !c.token)) throw new Error('a participant has no valid credential');
    if (!verifyTokens(roster.clients.map((c) => c.token), k, randomBytes))
      throw new Error('a participant has no valid credential');
    for (const c of roster.clients)
      if (!verifyAdvert(c.token!.ekPk, c.sig, state.roundId, c.cPk, c.sPk))
        throw new Error(`participant ${c.index} did not sign its keys`);
    // One credential per student per slot: a repeated credential means someone took two seats.
    if (new Set(roster.clients.map((c) => c.token!.ekPk)).size !== n) throw new Error('a credential appears twice in the roster');
  }
  const indices = roster.clients.map((c) => c.index);
  if (new Set(indices).size !== n || indices.some((i) => !Number.isInteger(i) || i < 1 || i > MAX_SHARES))
    throw new Error('invalid roster indices');
  const keys = roster.clients.flatMap((c) => [c.cPk, c.sPk]);
  if (new Set(keys).size !== keys.length) throw new Error('duplicate keys in roster');
  const me = roster.clients.find((c) => c.index === state.index);
  const myCPk = bytesToHex(publicKeyOf(hexToBytes(state.cSk)));
  const mySPk = bytesToHex(publicKeyOf(hexToBytes(state.sSk)));
  if (!me || me.cPk !== myCPk || me.sPk !== mySPk) throw new Error('roster does not contain my keys');

  const bSeed = randomBytes(32);
  const sShares = split(hexToBytes(state.sSk), indices, t, randomBytes);
  const bShares = split(bSeed, indices, t, randomBytes);
  const aad = aadFor(state.roundId);
  const cSk = hexToBytes(state.cSk);

  const message: ShareKeysMessage = { shares: [] };
  let mine: { of: number; s: string; b: string } | null = null;
  roster.clients.forEach((peer, k) => {
    if (peer.index === state.index) {
      mine = { of: state.index!, s: bytesToHex(sShares[k].y), b: bytesToHex(bShares[k].y) };
      return;
    }
    const key = agree(cSk, hexToBytes(peer.cPk), state.roundId, 'enc');
    const ct = seal(key, sharePlaintext(state.index!, peer.index, sShares[k].y, bShares[k].y), aad, randomBytes);
    message.shares.push({ to: peer.index, ct: bytesToHex(ct) });
  });

  return {
    state: {
      ...state,
      phase: 'shared',
      signed,
      threshold: t,
      roster: roster.clients,
      held: [mine!],
      bSeed: bytesToHex(bSeed),
    },
    message,
  };
}

/** Step 3. Decrypt the shares sent to us, then mask our input. */
export function maskedInput(
  state: ClientState,
  inbox: Inbox,
  input: number[],
): { state: ClientState; message: MaskedInputMessage } {
  if (state.phase !== 'shared' || !state.roster || !state.threshold || !state.bSeed) throw new Error('not ready to mask');
  if (input.length !== state.dim) throw new Error(`input must have ${state.dim} values`);
  const me = state.index!;
  const rosterIdx = new Set(state.roster.map((c) => c.index));
  const u2 = sortedUnique(inbox.u2);
  if (u2.length !== inbox.u2.length) throw new Error('duplicate clients in U2');
  if (!u2.every((i) => rosterIdx.has(i))) throw new Error('U2 is not a subset of the roster');
  if (!u2.includes(me)) throw new Error('I am not in U2');
  if (u2.length < state.threshold) throw new Error('too few clients left to finish the round');
  const senders = inbox.shares.map((s) => s.from);
  if (!sameSet(senders, u2.filter((i) => i !== me)) || senders.length !== u2.length - 1)
    throw new Error('inbox does not match U2');

  const aad = aadFor(state.roundId);
  const cSk = hexToBytes(state.cSk);
  const held = [...state.held!];
  for (const { from, ct } of inbox.shares) {
    const peer = state.roster.find((c) => c.index === from)!;
    const key = agree(cSk, hexToBytes(peer.cPk), state.roundId, 'enc');
    const p = open(key, hexToBytes(ct), aad);
    if (p.length !== 2 + 64 || p[0] !== from || p[1] !== me) throw new Error('share is not addressed to me');
    held.push({ of: from, s: bytesToHex(p.subarray(2, 34)), b: bytesToHex(p.subarray(34, 66)) });
  }

  const y = encode(input);
  addInto(y, prg(hexToBytes(state.bSeed), state.dim));
  const sSk = hexToBytes(state.sSk);
  for (const v of u2) {
    if (v === me) continue;
    const peer = state.roster.find((c) => c.index === v)!;
    const mask = prg(agree(sSk, hexToBytes(peer.sPk), state.roundId, 'mask'), state.dim);
    addInto(y, mask, me < v ? 1 : -1);
  }

  const { bSeed: _forget, ...rest } = state;
  return { state: { ...rest, phase: 'masked', u2, held }, message: { masked: Array.from(y) } };
}

function checkSurvivors(state: ClientState, u3In: number[]) {
  const u3 = sortedUnique(u3In);
  if (u3.length !== u3In.length) throw new Error('duplicate clients in U3');
  if (!u3.every((i) => state.u2!.includes(i))) throw new Error('U3 is not a subset of U2');
  if (!u3.includes(state.index!)) throw new Error('I am not in U3');
  if (u3.length < state.threshold!) throw new Error('too few survivors');
  return u3;
}

/** Signed mode, step 3½. Sign the survivor set. A client signs exactly one U3 per round. */
export function consistencyCheck(
  state: ClientState,
  u3In: number[],
  signer: { secretKey: string },
): { state: ClientState; message: ConsistencyMessage } {
  if (!state.signed || !state.u2 || !state.threshold) throw new Error('not a signed round');
  const u3 = checkSurvivors(state, u3In);
  if (state.phase === 'checked' || state.phase === 'unmasked') {
    if (!sameSet(state.checkedFor ?? [], u3)) throw new Error('already signed a different U3');
  } else if (state.phase !== 'masked') throw new Error('not ready for the consistency check');
  const sig = signConsistency(signer.secretKey, state.roundId, u3);
  const next: ClientState = state.phase === 'unmasked' ? state : { ...state, phase: 'checked', checkedFor: u3 };
  return { state: next, message: { sig } };
}

/** Step 4. Reveal b shares for survivors and s shares for dropouts. Never both for the same client. */
export function unmask(
  state: ClientState,
  u3In: number[],
  proof?: ConsistencyProof,
): { state: ClientState; message: UnmaskMessage } {
  if (!state.u2 || !state.held || !state.threshold) throw new Error('not ready to unmask');
  const u3 = checkSurvivors(state, u3In);
  if (state.signed) {
    // Only unmask for the U3 we signed, and only once enough peers have signed the very same U3.
    if (state.phase !== 'checked' && state.phase !== 'unmasked') throw new Error('consistency check required first');
    if (!sameSet(state.checkedFor ?? [], u3)) throw new Error('U3 differs from the one I signed');
    if (!proof || !sameSet(proof.u3, u3)) throw new Error('missing consistency proof');
    const signers = new Set<number>();
    for (const { index, sig } of proof.signatures) {
      const peer = state.roster!.find((c) => c.index === index);
      if (!peer?.token || !u3.includes(index) || signers.has(index)) continue;
      if (verifyConsistency(peer.token.ekPk, sig, state.roundId, u3)) signers.add(index);
    }
    if (signers.size < state.threshold) throw new Error('not enough peers confirmed the same survivor set');
  }
  if (state.phase === 'unmasked') {
    // A retry is fine (the response may have been lost); a different survivor set is an attack.
    if (!state.revealedFor || !sameSet(state.revealedFor, u3)) throw new Error('already unmasked for a different U3');
  } else if (state.phase !== (state.signed ? 'checked' : 'masked')) throw new Error('not ready to unmask');

  const message: UnmaskMessage = { bShares: [], sShares: [] };
  for (const h of state.held) {
    if (u3.includes(h.of)) message.bShares.push({ of: h.of, share: h.b });
    else message.sShares.push({ of: h.of, share: h.s });
  }
  return { state: { ...state, phase: 'unmasked', revealedFor: u3 }, message };
}

// ---- Server ---------------------------------------------------------------

export interface UnmaskInput {
  roundId: string;
  dim: number;
  threshold: number;
  roster: RosterEntry[];
  u2: number[];
  u3: number[];
  /** Masked inputs from every client in U3. */
  masked: Map<number, number[]>;
  /** Unmask responses, keyed by responder index (each responder is in U3). */
  responses: Map<number, UnmaskMessage>;
}

/** Recover Σ_{u ∈ U3} x_u (encoded, mod 2^32). Throws if the round cannot be completed safely. */
export function unmaskSum(r: UnmaskInput): Uint32Array {
  if (r.responses.size < r.threshold) throw new Error('not enough unmask responses');
  for (const u of r.u3) if (!r.masked.has(u)) throw new Error(`missing masked input from ${u}`);
  const dropped = r.u2.filter((v) => !r.u3.includes(v));

  const bShares = new Map<number, Share[]>();
  const sShares = new Map<number, Share[]>();
  for (const [responder, msg] of r.responses) {
    if (!r.u3.includes(responder)) throw new Error('response from a client outside U3');
    for (const { of, share } of msg.bShares) {
      if (!r.u3.includes(of)) throw new Error('b share for a client outside U3');
      (bShares.get(of) ?? bShares.set(of, []).get(of)!).push({ x: responder, y: hexToBytes(share) });
    }
    for (const { of, share } of msg.sShares) {
      if (!dropped.includes(of)) throw new Error('s share for a client that did not drop out');
      (sShares.get(of) ?? sShares.set(of, []).get(of)!).push({ x: responder, y: hexToBytes(share) });
    }
  }

  const sum = new Uint32Array(r.dim);
  for (const u of r.u3) {
    const y = r.masked.get(u)!;
    if (y.length !== r.dim || !y.every((v) => Number.isInteger(v) && v >= 0 && v < 2 ** 32))
      throw new Error(`malformed masked input from ${u}`);
    addInto(sum, Uint32Array.from(y));
    const shares = bShares.get(u) ?? [];
    if (shares.length < r.threshold) throw new Error(`not enough shares to remove the self mask of ${u}`);
    addInto(sum, prg(combine(shares.slice(0, r.threshold)), r.dim), -1);
  }

  const pk = (i: number) => hexToBytes(r.roster.find((c) => c.index === i)!.sPk);
  for (const v of dropped) {
    const shares = sShares.get(v) ?? [];
    if (shares.length < r.threshold) throw new Error(`not enough shares to remove the masks of dropped client ${v}`);
    const sSk = combine(shares.slice(0, r.threshold));
    if (bytesToHex(publicKeyOf(sSk)) !== bytesToHex(pk(v))) throw new Error(`reconstructed key of ${v} is wrong`);
    // Each survivor u added sign(u, v)·PRG(s_uv); remove it.
    for (const u of r.u3) addInto(sum, prg(agree(sSk, pk(u), r.roundId, 'mask'), r.dim), u < v ? -1 : 1);
  }
  return sum;
}
