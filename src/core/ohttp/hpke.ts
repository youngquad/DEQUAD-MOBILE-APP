/**
 * HPKE (RFC 9180), base mode, single-shot: just what Oblivious HTTP needs.
 *
 * KEM:  DHKEM(X25519, HKDF-SHA256)      kem_id 0x0020
 * KDF:  HKDF-SHA256                      kdf_id 0x0001
 * AEAD: AES-128-GCM (0x0001) or ChaCha20-Poly1305 (0x0003)
 *
 * Primitives from the audited @noble libraries. Interoperability with an
 * independent implementation (@hpke/core) is checked in the server tests.
 */
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export type RandomBytes = (n: number) => Uint8Array;

export const KEM_X25519_SHA256 = 0x0020;
export const KDF_HKDF_SHA256 = 0x0001;
export const AEAD_AES_128_GCM = 0x0001;
export const AEAD_CHACHA20_POLY1305 = 0x0003;

export interface Aead {
  id: number;
  Nk: number;
  Nn: number;
  seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Uint8Array;
  /** Throws if the tag doesn't verify. */
  open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array;
}

export const AEADS: Record<number, Aead> = {
  [AEAD_AES_128_GCM]: {
    id: AEAD_AES_128_GCM,
    Nk: 16,
    Nn: 12,
    seal: (k, n, a, p) => gcm(k, n, a).encrypt(p),
    open: (k, n, a, c) => gcm(k, n, a).decrypt(c),
  },
  [AEAD_CHACHA20_POLY1305]: {
    id: AEAD_CHACHA20_POLY1305,
    Nk: 32,
    Nn: 12,
    seal: (k, n, a, p) => chacha20poly1305(k, n, a).encrypt(p),
    open: (k, n, a, c) => chacha20poly1305(k, n, a).decrypt(c),
  },
};

const Nh = 32; // HKDF-SHA256
const i2osp = (n: number, len: number) => {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--, n = Math.floor(n / 256)) out[i] = n & 0xff;
  return out;
};
const HPKE_V1 = utf8ToBytes('HPKE-v1');

const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
  extract(sha256, concatBytes(HPKE_V1, suite, utf8ToBytes(label), ikm), salt);
const labeledExpand = (suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, L: number) =>
  expand(sha256, prk, concatBytes(i2osp(L, 2), HPKE_V1, suite, utf8ToBytes(label), info), L);

const KEM_SUITE = concatBytes(utf8ToBytes('KEM'), i2osp(KEM_X25519_SHA256, 2));
const EMPTY = new Uint8Array(0);

function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array) {
  const prk = labeledExtract(KEM_SUITE, EMPTY, 'eae_prk', dh);
  return labeledExpand(KEM_SUITE, prk, 'shared_secret', kemContext, 32);
}

export interface KeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}
export function generateKeyPair(randomBytes: RandomBytes): KeyPair {
  const secretKey = randomBytes(32);
  return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
}

/** A base-mode context after one Seal/Open (OHTTP uses sequence number 0 only) plus the exporter. */
export interface Context {
  key: Uint8Array;
  baseNonce: Uint8Array;
  exporterSecret: Uint8Array;
  aead: Aead;
  suite: Uint8Array;
}

function keySchedule(sharedSecret: Uint8Array, info: Uint8Array, aead: Aead): Context {
  const suite = concatBytes(utf8ToBytes('HPKE'), i2osp(KEM_X25519_SHA256, 2), i2osp(KDF_HKDF_SHA256, 2), i2osp(aead.id, 2));
  const pskIdHash = labeledExtract(suite, EMPTY, 'psk_id_hash', EMPTY);
  const infoHash = labeledExtract(suite, EMPTY, 'info_hash', info);
  const ctx = concatBytes(new Uint8Array([0]), pskIdHash, infoHash); // mode_base
  const secret = labeledExtract(suite, sharedSecret, 'secret', EMPTY);
  return {
    key: labeledExpand(suite, secret, 'key', ctx, aead.Nk),
    baseNonce: labeledExpand(suite, secret, 'base_nonce', ctx, aead.Nn),
    exporterSecret: labeledExpand(suite, secret, 'exp', ctx, Nh),
    aead,
    suite,
  };
}

/** Sender: encapsulate to pkR. `ephemeral` is only for tests with fixed vectors. */
export function setupBaseS(pkR: Uint8Array, info: Uint8Array, aead: Aead, randomBytes: RandomBytes, ephemeral?: KeyPair) {
  const e = ephemeral ?? generateKeyPair(randomBytes);
  const dh = x25519.getSharedSecret(e.secretKey, pkR); // throws on low-order points
  const enc = e.publicKey;
  return { enc, ctx: keySchedule(extractAndExpand(dh, concatBytes(enc, pkR)), info, aead) };
}

/** Recipient. */
export function setupBaseR(enc: Uint8Array, skR: Uint8Array, info: Uint8Array, aead: Aead): Context {
  const dh = x25519.getSharedSecret(skR, enc);
  const pkR = x25519.getPublicKey(skR);
  return keySchedule(extractAndExpand(dh, concatBytes(enc, pkR)), info, aead);
}

// Sequence number 0: the nonce is the base nonce.
export const sealFirst = (c: Context, aad: Uint8Array, pt: Uint8Array) => c.aead.seal(c.key, c.baseNonce, aad, pt);
export const openFirst = (c: Context, aad: Uint8Array, ct: Uint8Array) => c.aead.open(c.key, c.baseNonce, aad, ct);
export const exportSecret = (c: Context, exporterContext: Uint8Array, L: number) =>
  labeledExpand(c.suite, c.exporterSecret, 'sec', exporterContext, L);

/** Plain HKDF-SHA256, as OHTTP uses for responses. */
export const hkdfExtract = (salt: Uint8Array, ikm: Uint8Array) => extract(sha256, ikm, salt);
export const hkdfExpand = (prk: Uint8Array, info: string, L: number) => expand(sha256, prk, utf8ToBytes(info), L);
