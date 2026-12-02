/**
 * Cryptographic building blocks, all from the audited @noble libraries:
 * X25519 key agreement, HKDF-SHA256, ChaCha20-Poly1305 and a ChaCha20 PRG.
 *
 * Randomness is injected (`RandomBytes`) so the same code runs on the phone
 * (expo-crypto), the server (node:crypto) and in deterministic tests.
 */
import { chacha20, chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export type RandomBytes = (n: number) => Uint8Array;

export { bytesToHex, hexToBytes };

const PROTOCOL = 'dequad-secagg-v1';

export interface KeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

export function keyPair(randomBytes: RandomBytes): KeyPair {
  const secretKey = randomBytes(32);
  return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
}

export const publicKeyOf = (secretKey: Uint8Array) => x25519.getPublicKey(secretKey);

/** Pairwise key for one purpose in one round. Symmetric: agree(a, B) === agree(b, A). Throws on low-order points. */
export function agree(secretKey: Uint8Array, publicKey: Uint8Array, roundId: string, purpose: 'enc' | 'mask'): Uint8Array {
  const shared = x25519.getSharedSecret(secretKey, publicKey);
  return hkdf(sha256, shared, utf8ToBytes(roundId), utf8ToBytes(`${PROTOCOL} ${purpose}`), 32);
}

/** Authenticated encryption; returns nonce ‖ ciphertext ‖ tag. */
export function seal(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, randomBytes: RandomBytes): Uint8Array {
  const nonce = randomBytes(12);
  return concatBytes(nonce, chacha20poly1305(key, nonce, aad).encrypt(plaintext));
}

/** Throws if the ciphertext was tampered with or the key/AAD is wrong. */
export function open(key: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Uint8Array {
  if (sealed.length < 12 + 16) throw new Error('ciphertext too short');
  return chacha20poly1305(key, sealed.subarray(0, 12), aad).decrypt(sealed.subarray(12));
}

/** Expand a 32-byte seed into `length` pseudorandom uint32s (ChaCha20 keystream, zero nonce: each seed is used once). */
export function prg(seed: Uint8Array, length: number): Uint32Array {
  const stream = chacha20(seed, new Uint8Array(12), new Uint8Array(length * 4));
  const view = new DataView(stream.buffer, stream.byteOffset, stream.byteLength);
  const out = new Uint32Array(length);
  for (let i = 0; i < length; i++) out[i] = view.getUint32(i * 4, true);
  return out;
}

export const aadFor = (roundId: string) => utf8ToBytes(`${PROTOCOL} ${roundId}`);
