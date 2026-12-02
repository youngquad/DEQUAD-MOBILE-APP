/**
 * Anonymous round credentials: blind BLS signatures (Boldyreva, PKC 2003) on BLS12-381.
 *
 * Goal: a phone can prove "I am an enrolled student, and this is my only seat
 * in this round" without the aggregation server being able to tell that the
 * same phone took part in two rounds, and without the enrolment authority
 * learning which rounds a phone took part in.
 *
 *  - Rounds are numbered by (epoch, slot): epoch = UTC day, slot 0..TOKEN_SLOTS−1.
 *  - The authority has a separate BLS key for every (epoch, slot), derived from
 *    its secret, and publishes each public key in a statement signed with its
 *    pinned Ed25519 key. A credential signed for one slot is useless in any other.
 *  - Ahead of time, an enrolled phone asks for ONE credential per (epoch, slot).
 *    It makes a throwaway Ed25519 key `ek` per credential, hashes
 *    (epoch, slot, ekPk) to a curve point M, and sends only r·M (r random). The
 *    authority signs r·M; the phone divides r out and has an ordinary BLS
 *    signature on M that the authority has never seen.
 *  - In the round the phone shows (token, ekPk) and signs with ek. Every phone
 *    checks every token, so the server still can't invent participants.
 */
import { bls12_381 } from '@noble/curves/bls12-381.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes, type RandomBytes } from './crypto';
import { signingKeyPair, verifyCertificate, type DeviceIdentity } from './identity';

const bls = bls12_381.shortSignatures; // signatures in G1 (48 bytes), keys in G2
const Fr = bls12_381.fields.Fr;
const G1 = bls12_381.G1.Point;
const G2 = bls12_381.G2.Point;
const DST = 'DEQUAD-ROUND-TOKEN-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_';
const KEY_CONTEXT = 'dequad-epoch-key-v1';
const REQUEST_CONTEXT = 'dequad-token-request-v1';

/** Rounds per UTC day that a phone can take part in. Each needs its own credential. */
export const TOKEN_SLOTS = 6;
/** How many days ahead a phone may hold credentials for. */
export const TOKEN_DAYS_AHEAD = 7;

export const epochOf = (d: Date) => d.toISOString().slice(0, 10);

export interface EpochKeyStatement {
  epoch: string;
  slot: number;
  /** BLS public key for this (epoch, slot), compressed G2, hex. */
  pk: string;
  /** Authority's Ed25519 signature over (epoch, slot, pk). */
  sig: string;
}

export interface RoundToken {
  epoch: string;
  slot: number;
  /** Throwaway Ed25519 public key; its secret signs this phone's messages in the round. */
  ekPk: string;
  /** BLS signature on (epoch, slot, ekPk), compressed G1, hex. */
  sig: string;
}

/** A credential held by a phone: the token plus the throwaway key's secret. */
export interface RoundCredential {
  token: RoundToken;
  secretKey: string;
  epochKey: EpochKeyStatement;
}

const scalarFrom = (bytes: Uint8Array) => {
  const s = Fr.create(BigInt('0x' + bytesToHex(bytes)));
  if (s === 0n) throw new Error('zero scalar');
  return s;
};
const tokenPoint = (epoch: string, slot: number, ekPk: string) =>
  bls.hash(utf8ToBytes(`${epoch}|${slot}|${ekPk}`), DST);
const statementMessage = (epoch: string, slot: number, pk: string) => utf8ToBytes(`${KEY_CONTEXT}|${epoch}|${slot}|${pk}`);

// ---- Authority ---------------------------------------------------------------

function epochScalar(authoritySecretKey: string, epoch: string, slot: number) {
  // 48 bytes before reducing mod r keeps the bias negligible.
  return scalarFrom(hkdf(sha256, hexToBytes(authoritySecretKey), utf8ToBytes(KEY_CONTEXT), utf8ToBytes(`${epoch}|${slot}`), 48));
}

export function epochKeyStatement(authoritySecretKey: string, epoch: string, slot: number): EpochKeyStatement {
  const pk = G2.BASE.multiply(epochScalar(authoritySecretKey, epoch, slot)).toHex(true);
  const sig = bytesToHex(ed25519.sign(statementMessage(epoch, slot, pk), hexToBytes(authoritySecretKey)));
  return { epoch, slot, pk, sig };
}

/** Sign a blinded point. The authority learns nothing about the token it is helping to make. */
export function blindSign(authoritySecretKey: string, epoch: string, slot: number, blindedHex: string): string {
  const p = G1.fromHex(blindedHex); // throws on invalid points
  if (p.equals(G1.ZERO)) throw new Error('invalid point');
  return p.multiply(epochScalar(authoritySecretKey, epoch, slot)).toHex(true);
}

// ---- Phone ----------------------------------------------------------------------

export interface BlindRequest {
  epoch: string;
  slot: number;
  blinded: string;
}
export interface PendingCredential {
  request: BlindRequest;
  /** Kept on the phone only. */
  r: string;
  ekPk: string;
  secretKey: string;
}

export function blindRequest(epoch: string, slot: number, randomBytes: RandomBytes): PendingCredential {
  const ek = signingKeyPair(randomBytes);
  const r = scalarFrom(randomBytes(48));
  const blinded = tokenPoint(epoch, slot, ek.publicKey).multiply(r).toHex(true);
  return { request: { epoch, slot, blinded }, r: r.toString(16), ekPk: ek.publicKey, secretKey: ek.secretKey };
}

/** Remove the blinding and check the result, so a misbehaving authority can't hand out marked or bad tokens. */
export function finishCredential(
  pending: PendingCredential,
  blindSigHex: string,
  epochKey: EpochKeyStatement,
  authorityPk: string,
): RoundCredential {
  const { epoch, slot } = pending.request;
  if (!verifyEpochKey(epochKey, authorityPk) || epochKey.epoch !== epoch || epochKey.slot !== slot)
    throw new Error('invalid epoch key');
  const r = BigInt('0x' + pending.r);
  const sig = G1.fromHex(blindSigHex).multiply(Fr.inv(r)).toHex(true);
  const token: RoundToken = { epoch, slot, ekPk: pending.ekPk, sig };
  if (!verifyToken(token, epochKey)) throw new Error('the authority returned an invalid token');
  return { token, secretKey: pending.secretKey, epochKey };
}

// ---- Verification (phones and server) --------------------------------------------

export function verifyEpochKey(s: unknown, authorityPk: string): s is EpochKeyStatement {
  const k = s as EpochKeyStatement;
  if (typeof k !== 'object' || k === null || typeof k.epoch !== 'string' || !Number.isInteger(k.slot)) return false;
  if (typeof k.pk !== 'string' || !/^[0-9a-f]{192}$/.test(k.pk) || typeof k.sig !== 'string' || !/^[0-9a-f]{128}$/.test(k.sig))
    return false;
  try {
    return ed25519.verify(hexToBytes(k.sig), statementMessage(k.epoch, k.slot, k.pk), hexToBytes(authorityPk));
  } catch {
    return false;
  }
}

const wellFormed = (t: unknown): t is RoundToken => {
  const k = t as RoundToken;
  return (
    typeof k === 'object' &&
    k !== null &&
    typeof k.epoch === 'string' &&
    Number.isInteger(k.slot) &&
    typeof k.ekPk === 'string' &&
    /^[0-9a-f]{64}$/.test(k.ekPk) &&
    typeof k.sig === 'string' &&
    /^[0-9a-f]{96}$/.test(k.sig)
  );
};

export function verifyToken(t: unknown, epochKey: EpochKeyStatement): t is RoundToken {
  if (!wellFormed(t) || t.epoch !== epochKey.epoch || t.slot !== epochKey.slot) return false;
  try {
    return bls.verify(G1.fromHex(t.sig), tokenPoint(t.epoch, t.slot, t.ekPk), G2.fromHex(epochKey.pk));
  } catch {
    return false;
  }
}

/**
 * Check many tokens at once with a random linear combination: two pairings in
 * total instead of two per token. A forged token makes it fail except with
 * probability about 2^-128.
 */
export function verifyTokens(tokens: unknown[], epochKey: EpochKeyStatement, randomBytes: RandomBytes): boolean {
  if (tokens.length === 0) return true;
  if (!tokens.every((t) => wellFormed(t) && t.epoch === epochKey.epoch && t.slot === epochKey.slot)) return false;
  try {
    let S = G1.ZERO;
    let M = G1.ZERO;
    for (const t of tokens as RoundToken[]) {
      const c = BigInt('0x' + bytesToHex(randomBytes(16))) + 1n;
      S = S.add(G1.fromHex(t.sig).multiply(c));
      M = M.add(tokenPoint(t.epoch, t.slot, t.ekPk).multiply(c));
    }
    return bls.verify(S, M, G2.fromHex(epochKey.pk));
  } catch {
    return false;
  }
}

// ---- Asking the authority for credentials -------------------------------------------

/**
 * The phone proves it is enrolled with its device certificate, and asks for
 * blind signatures. The authority learns which student wants credentials for
 * which days, but never the credentials themselves.
 */
export interface TokenRequest {
  cert: DeviceIdentity['cert'];
  requests: BlindRequest[];
  /** Milliseconds since the epoch; the authority refuses stale requests. */
  ts: number;
  sig: string;
}
export interface TokenResponse {
  tokens: { epoch: string; slot: number; blindSig: string }[];
  epochKeys: EpochKeyStatement[];
}

const requestMessage = (requests: BlindRequest[], ts: number) =>
  utf8ToBytes(`${REQUEST_CONTEXT}|${ts}|${requests.map((r) => `${r.epoch},${r.slot},${r.blinded}`).join(';')}`);

export function signTokenRequest(identity: DeviceIdentity, requests: BlindRequest[], now: Date): TokenRequest {
  const ts = now.getTime();
  const sig = bytesToHex(ed25519.sign(requestMessage(requests, ts), hexToBytes(identity.secretKey)));
  return { cert: identity.cert, requests, ts, sig };
}

/** Authority side: is this a fresh request from an enrolled device? Returns the device key if so. */
export function verifyTokenRequest(body: TokenRequest, authorityPk: string, now: Date, maxSkewMs = 5 * 60_000): string | null {
  if (!verifyCertificate(body.cert, authorityPk, now)) return null;
  if (!Number.isSafeInteger(body.ts) || Math.abs(now.getTime() - body.ts) > maxSkewMs) return null;
  if (typeof body.sig !== 'string' || !/^[0-9a-f]{128}$/.test(body.sig)) return null;
  try {
    return ed25519.verify(hexToBytes(body.sig), requestMessage(body.requests, body.ts), hexToBytes(body.cert.devicePk))
      ? body.cert.devicePk
      : null;
  } catch {
    return null;
  }
}

/** The (epoch, slot) pairs a phone may hold credentials for, starting today. */
export function upcomingSlots(now: Date, days = TOKEN_DAYS_AHEAD): { epoch: string; slot: number }[] {
  const out: { epoch: string; slot: number }[] = [];
  for (let d = 0; d <= days; d++) {
    const epoch = epochOf(new Date(now.getTime() + d * 86_400_000));
    for (let slot = 0; slot < TOKEN_SLOTS; slot++) out.push({ epoch, slot });
  }
  return out;
}
