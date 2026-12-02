/**
 * Fixed-point encoding of model updates into Z/2^32, so masks can be added
 * and cancel exactly. Each coordinate is clamped to ±CLAMP before encoding;
 * the sum of up to MAX_SHARES clients then cannot wrap around.
 */
export const SCALE = 2 ** 16;
/**
 * Honest coordinates are a clipped gradient (|g| ≤ 1) plus N(0, 1) noise, so
 * |x| > 8 has probability around 1e-15. Clamping there changes nothing for
 * honest clients and bounds what an honest-but-buggy client can contribute.
 * (A malicious client can ignore the clamp; see the README.)
 */
export const CLAMP = 8;

export function encode(values: number[]): Uint32Array {
  return Uint32Array.from(values, (v) => {
    if (!Number.isFinite(v)) throw new Error('cannot encode a non-finite value');
    const c = Math.max(-CLAMP, Math.min(CLAMP, v));
    return Math.round(c * SCALE) >>> 0;
  });
}

/** Interpret each uint32 as a signed two's-complement integer and rescale. */
export function decode(sum: Uint32Array): number[] {
  return Array.from(sum, (u) => (u | 0) / SCALE);
}

export function addInto(acc: Uint32Array, v: Uint32Array, sign: 1 | -1 = 1) {
  if (acc.length !== v.length) throw new Error('length mismatch');
  for (let i = 0; i < acc.length; i++) acc[i] = (acc[i] + sign * v[i]) >>> 0;
}
