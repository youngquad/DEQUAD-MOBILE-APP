/**
 * Shamir secret sharing over GF(2^8), byte by byte (AES field, polynomial 0x11b).
 * Share x-coordinates are 1..255, so a round can have at most 255 participants.
 */
import type { RandomBytes } from './crypto';

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    // multiply by the generator 3 = x ⊕ 2x
    let x2 = x << 1;
    if (x2 & 0x100) x2 ^= 0x11b;
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

const mul = (a: number, b: number) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
const div = (a: number, b: number) => {
  if (b === 0) throw new Error('division by zero in GF(256)');
  return a === 0 ? 0 : EXP[LOG[a] + 255 - LOG[b]];
};

export const MAX_SHARES = 255;

export interface Share {
  x: number;
  y: Uint8Array;
}

/** Split `secret` so that any `threshold` of the shares at `xs` recover it, and fewer reveal nothing. */
export function split(secret: Uint8Array, xs: number[], threshold: number, randomBytes: RandomBytes): Share[] {
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > xs.length) throw new Error('invalid threshold');
  if (new Set(xs).size !== xs.length || xs.some((x) => !Number.isInteger(x) || x < 1 || x > MAX_SHARES))
    throw new Error('share x-coordinates must be distinct integers in 1..255');
  const coeffs = randomBytes((threshold - 1) * secret.length);
  return xs.map((x) => {
    const y = new Uint8Array(secret.length);
    for (let b = 0; b < secret.length; b++) {
      // Horner: a0 + x(a1 + x(a2 + …))
      let acc = 0;
      for (let k = threshold - 2; k >= 0; k--) acc = mul(acc, x) ^ coeffs[k * secret.length + b];
      y[b] = mul(acc, x) ^ secret[b];
    }
    return { x, y };
  });
}

/** Lagrange interpolation at 0. Pass exactly `threshold` shares (more is fine, they must be consistent). */
export function combine(shares: Share[]): Uint8Array {
  if (shares.length === 0) throw new Error('no shares');
  const len = shares[0].y.length;
  if (shares.some((s) => s.y.length !== len)) throw new Error('shares have different lengths');
  if (new Set(shares.map((s) => s.x)).size !== shares.length) throw new Error('duplicate share');
  const out = new Uint8Array(len);
  for (let i = 0; i < shares.length; i++) {
    // basis_i(0) = Π_{j≠i} x_j / (x_j − x_i); subtraction is XOR in GF(2^8)
    let basis = 1;
    for (let j = 0; j < shares.length; j++) {
      if (i === j) continue;
      basis = mul(basis, div(shares[j].x, shares[j].x ^ shares[i].x));
    }
    for (let b = 0; b < len; b++) out[b] ^= mul(shares[i].y[b], basis);
  }
  return out;
}
