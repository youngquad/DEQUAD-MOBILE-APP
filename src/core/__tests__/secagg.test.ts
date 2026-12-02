import { describe, expect, it } from 'vitest';
import { combine, split } from '../secagg/shamir';
import { decode, encode, CLAMP } from '../secagg/encoding';
import {
  advertise,
  maskedInput,
  shareKeys,
  unmask,
  unmaskSum,
  type ClientState,
  type Inbox,
  type RosterEntry,
  type ShareKeysMessage,
  type UnmaskMessage,
} from '../secagg/protocol';

const rb = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const DIM = 7;
const policy = { minClients: 3 };

describe('Shamir over GF(256)', () => {
  it('any t shares recover the secret; t−1 shares do not', () => {
    const secret = rb(32);
    const xs = [3, 9, 17, 200, 255];
    const shares = split(secret, xs, 3, rb);
    expect(combine([shares[0], shares[2], shares[4]])).toEqual(secret);
    expect(combine([shares[4], shares[1], shares[3]])).toEqual(secret);
    expect(combine(shares)).toEqual(secret);
    expect(combine(shares.slice(0, 2))).not.toEqual(secret);
  });

  it('rejects invalid parameters', () => {
    expect(() => split(rb(4), [1, 1, 2], 2, rb)).toThrow();
    expect(() => split(rb(4), [0, 1, 2], 2, rb)).toThrow();
    expect(() => split(rb(4), [1, 2], 3, rb)).toThrow();
  });
});

describe('fixed-point encoding', () => {
  it('round-trips signed values and sums without overflow', () => {
    const v = [-1.5, 0, 2.25, -CLAMP, CLAMP, 0.0001, -3.3];
    decode(encode(v)).forEach((x, i) => expect(x).toBeCloseTo(v[i], 4));
    expect(decode(encode([100]))[0]).toBe(CLAMP);
    expect(() => encode([NaN])).toThrow();
  });
});

/** Simulates a full round through the four phases, with optional dropouts after phases 2 and 3. */
function runRound(opts: { n: number; dropAfterShare?: number[]; dropAfterMask?: number[]; threshold?: number }) {
  const roundId = 'round-test';
  const inputs = Array.from({ length: opts.n }, (_, i) =>
    Array.from({ length: DIM }, (_, j) => Math.sin(i * 7 + j) * 2),
  );
  let states: ClientState[] = [];
  const roster: RosterEntry[] = [];
  for (let i = 0; i < opts.n; i++) {
    const { state, message } = advertise(roundId, DIM, rb);
    state.index = i + 1;
    states.push(state);
    roster.push({ index: i + 1, ...message });
  }
  const threshold = opts.threshold ?? Math.floor(opts.n / 2) + 1;

  // Phase 2
  const sent = new Map<number, ShareKeysMessage>();
  states = states.map((s) => {
    const r = shareKeys(s, { threshold, clients: roster }, rb, policy);
    sent.set(s.index!, r.message);
    return r.state;
  });
  const u2 = roster.map((c) => c.index).filter((i) => !opts.dropAfterShare?.includes(i));
  const inboxFor = (me: number): Inbox => ({
    u2,
    shares: u2
      .filter((from) => from !== me)
      .map((from) => ({ from, ct: sent.get(from)!.shares.find((s) => s.to === me)!.ct })),
  });

  // Phase 3
  const masked = new Map<number, number[]>();
  const byIndex = new Map(states.map((s) => [s.index!, s]));
  for (const i of u2) {
    const r = maskedInput(byIndex.get(i)!, inboxFor(i), inputs[i - 1]);
    byIndex.set(i, r.state);
    masked.set(i, r.message.masked);
  }
  const u3 = u2.filter((i) => !opts.dropAfterMask?.includes(i));
  for (const i of u2) if (!u3.includes(i)) masked.delete(i);

  // Phase 4
  const responses = new Map<number, UnmaskMessage>();
  for (const i of u3) {
    const r = unmask(byIndex.get(i)!, u3);
    byIndex.set(i, r.state);
    responses.set(i, r.message);
  }
  const sum = decode(unmaskSum({ roundId, dim: DIM, threshold, roster, u2, u3, masked, responses }));
  const expected = Array.from({ length: DIM }, (_, j) => u3.reduce((s, i) => s + inputs[i - 1][j], 0));
  return { sum, expected, masked, inputs, byIndex, u3, roster, threshold, u2 };
}

describe('secure aggregation round', () => {
  it('recovers the exact sum with no dropouts', () => {
    const { sum, expected } = runRound({ n: 8 });
    sum.forEach((x, j) => expect(x).toBeCloseTo(expected[j], 3));
  });

  it('recovers the sum of survivors when clients drop out after sharing and after masking', () => {
    const { sum, expected } = runRound({ n: 10, dropAfterShare: [2, 7], dropAfterMask: [4] });
    sum.forEach((x, j) => expect(x).toBeCloseTo(expected[j], 3));
  });

  it('masked inputs look nothing like the real inputs', () => {
    const { masked, inputs } = runRound({ n: 5 });
    const y = decode(Uint32Array.from(masked.get(1)!));
    // A masked coordinate is uniform over ±32768; the real one is within ±2.
    expect(y.some((v, j) => Math.abs(v - inputs[0][j]) > 100)).toBe(true);
  });

  it('a client refuses to unmask for a different survivor set (would expose its input)', () => {
    const { byIndex, u3 } = runRound({ n: 6, dropAfterMask: [6] });
    const s = byIndex.get(1)!;
    expect(() => unmask(s, u3)).not.toThrow(); // retry with the same set is fine
    expect(() => unmask(s, u3.filter((i) => i !== 2))).toThrow(/different U3/);
  });

  it('aborts when too few clients remain', () => {
    expect(() => runRound({ n: 6, dropAfterShare: [1, 2, 3] })).toThrow(/too few/);
    expect(() => runRound({ n: 6, dropAfterMask: [4, 5, 6] })).toThrow(/too few/);
  });

  it('clients refuse unsafe rosters', () => {
    const { state, message } = advertise('r', DIM, rb);
    state.index = 1;
    const others = Array.from({ length: 4 }, (_, i) => ({ index: i + 2, ...advertise('r', DIM, rb).message }));
    const clients = [{ index: 1, ...message }, ...others];
    expect(() => shareKeys(state, { threshold: 2, clients }, rb, policy)).toThrow(/threshold/);
    expect(() => shareKeys(state, { threshold: 3, clients: clients.slice(0, 2) }, rb, policy)).toThrow(/minimum/);
    expect(() => shareKeys(state, { threshold: 3, clients: [{ ...clients[0], sPk: others[0].sPk }, ...others] }, rb, policy)).toThrow();
    expect(() => shareKeys(state, { threshold: 3, clients }, rb, policy)).not.toThrow();
  });

  it('rejects tampered or misaddressed shares', () => {
    const roundId = 'r2';
    const a = advertise(roundId, DIM, rb);
    const b = advertise(roundId, DIM, rb);
    const c = advertise(roundId, DIM, rb);
    [a, b, c].forEach((x, i) => (x.state.index = i + 1));
    const roster = { threshold: 2, clients: [a, b, c].map((x, i) => ({ index: i + 1, ...x.message })) };
    const sa = shareKeys(a.state, roster, rb, policy);
    const sb = shareKeys(b.state, roster, rb, policy);
    const sc = shareKeys(c.state, roster, rb, policy);
    const ctTo = (m: ShareKeysMessage, to: number) => m.shares.find((s) => s.to === to)!.ct;
    const flip = (hex: string) => hex.slice(0, -2) + (hex.slice(-2) === '00' ? '01' : '00');
    const input = Array(DIM).fill(0);
    expect(() =>
      maskedInput(sa.state, { u2: [1, 2, 3], shares: [{ from: 2, ct: flip(ctTo(sb.message, 1)) }, { from: 3, ct: ctTo(sc.message, 1) }] }, input),
    ).toThrow();
    // C's share for B, replayed to A as if it were for A.
    expect(() =>
      maskedInput(sa.state, { u2: [1, 2, 3], shares: [{ from: 2, ct: ctTo(sb.message, 1) }, { from: 3, ct: ctTo(sc.message, 2) }] }, input),
    ).toThrow();
  });
});
