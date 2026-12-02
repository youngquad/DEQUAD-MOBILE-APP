import { describe, expect, it } from 'vitest';
import { combine, split, type Share } from '../secagg/shamir';
import { aadFor, open } from '../secagg/crypto';
import {
  consistencyCheck,
  plainThreshold,
  signedThreshold,
  type ConsistencyProof,
} from '../secagg/protocol';
import { issueCertificate, signingKeyPair, verifyCertificate } from '../secagg/identity';
import {
  blindRequest,
  blindSign,
  epochKeyStatement,
  finishCredential,
  verifyToken,
  verifyTokens,
  type RoundCredential,
} from '../secagg/tokens';
import { agree, hexToBytes, prg } from '../secagg/crypto';
import { combine as shamirCombine } from '../secagg/shamir';
import { addInto } from '../secagg/encoding';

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

// ---------------------------------------------------------------------------
// Malicious server: attacks that work on the honest-but-curious protocol, and
// are stopped by signed rounds.
// ---------------------------------------------------------------------------

const authority = signingKeyPair(rb);
const NOW = new Date('2026-12-02T12:00:00Z');
const EPOCH = '2026-12-02';
const KEY = epochKeyStatement(authority.secretKey, EPOCH, 0);
/** A phone gets an anonymous credential for (epoch, slot) through the real blind-signing flow. */
const enrol = (epoch = EPOCH, slot = 0, authoritySecret = authority.secretKey): RoundCredential => {
  const pending = blindRequest(epoch, slot, rb);
  const blindSig = blindSign(authoritySecret, epoch, slot, pending.request.blinded);
  const statement = epochKeyStatement(authoritySecret, epoch, slot);
  return finishCredential(pending, blindSig, statement, signingKeyPair(() => hexToBytes(authoritySecret)).publicKey);
};
const signedPolicy = { minClients: 3, authorityPk: authority.publicKey, now: NOW };

interface Phone {
  idx: number;
  state: ClientState;
  input: number[];
  id?: RoundCredential;
}

/** Phases 1–3 for n phones (no dropouts). Returns the phones holding their masked inputs. */
function upToMasked(n: number, signed: boolean) {
  const roundId = `round-${signed ? 's' : 'u'}-${Math.random()}`;
  const phones: Phone[] = [];
  const roster: RosterEntry[] = [];
  for (let i = 1; i <= n; i++) {
    const id = signed ? enrol() : undefined;
    const a = advertise(roundId, DIM, rb, id);
    a.state.index = i;
    phones.push({ idx: i, state: a.state, input: Array.from({ length: DIM }, (_, j) => (i + j) / 10), id });
    roster.push({ index: i, ...a.message });
  }
  const threshold = signed ? signedThreshold(n) : plainThreshold(n);
  const sent = new Map<number, ShareKeysMessage>();
  for (const p of phones) {
    const r = shareKeys(p.state, { threshold, clients: roster, epochKey: signed ? KEY : undefined }, rb, signed ? signedPolicy : policy);
    p.state = r.state;
    sent.set(p.idx, r.message);
  }
  const u2 = phones.map((p) => p.idx);
  const masked = new Map<number, number[]>();
  for (const p of phones) {
    const inbox = {
      u2,
      shares: u2.filter((f) => f !== p.idx).map((from) => ({ from, ct: sent.get(from)!.shares.find((s) => s.to === p.idx)!.ct })),
    };
    const m = maskedInput(p.state, inbox, p.input);
    p.state = m.state;
    masked.set(p.idx, m.message.masked);
  }
  return { roundId, phones, roster, threshold, u2, masked };
}

describe('device certificates', () => {
  it('verify only with the pinned authority, before expiry, unmodified', () => {
    const id = { cert: issueCertificate(authority.secretKey, signingKeyPair(rb).publicKey, '2026-12-31') };
    expect(verifyCertificate(id.cert, authority.publicKey, NOW)).toBe(true);
    expect(verifyCertificate(id.cert, authority.publicKey, new Date('2027-01-01'))).toBe(false);
    expect(verifyCertificate(id.cert, signingKeyPair(rb).publicKey, NOW)).toBe(false);
    expect(verifyCertificate({ ...id.cert, notAfter: '2030-01-01' }, authority.publicKey, NOW)).toBe(false);
  });
});

describe('signed rounds', () => {
  it('complete normally and recover the exact sum', () => {
    const { roundId, phones, roster, threshold, u2, masked } = upToMasked(9, true);
    const sigs = phones.map((p) => {
      const c = consistencyCheck(p.state, u2, p.id!);
      p.state = c.state;
      return { index: p.idx, sig: c.message.sig };
    });
    const proof: ConsistencyProof = { u3: u2, signatures: sigs };
    const responses = new Map(phones.map((p) => [p.idx, unmask(p.state, u2, proof).message]));
    const sum = decode(unmaskSum({ roundId, dim: DIM, threshold, roster, u2, u3: u2, masked, responses }));
    const expected = Array.from({ length: DIM }, (_, j) => phones.reduce((s, p) => s + p.input[j], 0));
    sum.forEach((x, j) => expect(x).toBeCloseTo(expected[j], 3));
  });

  it('refuse rosters with forged, wrong-slot, replayed or repeated credentials, or a threshold ≤ 2n/3', () => {
    const roundId = 'r-roster';
    const ids = Array.from({ length: 6 }, () => enrol());
    const ads = ids.map((id, i) => {
      const a = advertise(roundId, DIM, rb, id);
      a.state.index = i + 1;
      return a;
    });
    const clients = ads.map((a, i) => ({ index: i + 1, ...a.message }));
    const me = ads[0].state;
    const ok = { threshold: signedThreshold(6), clients, epochKey: KEY };
    const swapLast = (extra: object) => ({ ...ok, clients: [...clients.slice(0, 5), { index: 6, ...extra } as RosterEntry] });
    expect(() => shareKeys(me, ok, rb, signedPolicy)).not.toThrow();
    expect(() => shareKeys(me, { ...ok, threshold: plainThreshold(6) }, rb, signedPolicy)).toThrow(/threshold/);
    // A participant the server invented, with a credential from its own "authority".
    const fake = advertise(roundId, DIM, rb, enrol(EPOCH, 0, signingKeyPair(rb).secretKey)).message;
    expect(() => shareKeys(me, swapLast(fake), rb, signedPolicy)).toThrow(/credential/);
    // A genuine credential, but for another slot: one student, two rounds' worth of seats.
    const otherSlot = advertise(roundId, DIM, rb, enrol(EPOCH, 1)).message;
    expect(() => shareKeys(me, swapLast(otherSlot), rb, signedPolicy)).toThrow(/credential/);
    // A real advert from another round, replayed.
    const old = advertise('another-round', DIM, rb, ids[5]).message;
    expect(() => shareKeys(me, swapLast(old), rb, signedPolicy)).toThrow(/sign/);
    // The same credential twice.
    const twice = advertise(roundId, DIM, rb, ids[1]).message;
    expect(() => shareKeys(me, swapLast(twice), rb, signedPolicy)).toThrow(/twice/);
    // The round claims a different slot key from the one my credential came from.
    expect(() => shareKeys(me, { ...ok, epochKey: epochKeyStatement(authority.secretKey, EPOCH, 1) }, rb, signedPolicy)).toThrow(/differs/);
  });

  it('a phone signs only one survivor set and will not unmask without enough matching signatures', () => {
    const { phones, u2 } = upToMasked(6, true);
    const p = phones[0];
    const c = consistencyCheck(p.state, u2, p.id!);
    expect(() => consistencyCheck(c.state, u2.slice(0, 5), p.id!)).toThrow(/different U3/);
    const few = { u3: u2, signatures: [{ index: 1, sig: c.message.sig }] };
    expect(() => unmask(c.state, u2, few)).toThrow(/not enough/);
    expect(() => unmask(p.state, u2)).toThrow(/consistency check/);
  });
});

describe('attacks by a malicious server', () => {
  it('key substitution: unsigned phones leak their inputs; signed phones refuse the roster', () => {
    // The server shows phone 1 a roster in which every OTHER phone's keys are the server's own.
    const n = 6;
    const roundId = 'mitm';
    const victim = advertise(roundId, DIM, rb);
    victim.state.index = 1;
    const server = Array.from({ length: n - 1 }, () => advertise(roundId, DIM, rb));
    const clients = [{ index: 1, ...victim.message }, ...server.map((s, k) => ({ index: k + 2, ...s.message }))];
    const t = plainThreshold(n);
    const shared = shareKeys(victim.state, { threshold: t, clients }, rb, policy);
    // The server decrypts every share the victim "sent to its peers" and rebuilds both of the victim's secrets.
    const sShares = [], bShares = [];
    for (const { to, ct } of shared.message.shares) {
      const key = agree(hexToBytes(server[to - 2].state.cSk), hexToBytes(victim.message.cPk), roundId, 'enc');
      const p = open(key, hexToBytes(ct), aadFor(roundId));
      sShares.push({ x: to, y: p.subarray(2, 34) });
      bShares.push({ x: to, y: p.subarray(34, 66) });
    }
    const inbox = { u2: clients.map((c) => c.index), shares: [] as { from: number; ct: string }[] };
    for (const s of server) {
      // The fake peers send the victim valid shares so it carries on.
      const r = shareKeys({ ...s.state, index: clients.find((c) => c.cPk === s.message.cPk)!.index }, { threshold: t, clients }, rb, policy);
      inbox.shares.push({ from: r.state.index!, ct: r.message.shares.find((x) => x.to === 1)!.ct });
    }
    const secret = [0.3, -1.2, 0.7, 0, 2, -0.5, 1.1];
    const y = Uint32Array.from(maskedInput(shared.state, inbox, secret).message.masked);
    const sSk = shamirCombine(sShares.slice(0, t));
    addInto(y, prg(shamirCombine(bShares.slice(0, t)), DIM), -1);
    for (const c of clients.slice(1)) addInto(y, prg(agree(sSk, hexToBytes(c.sPk), roundId, 'mask'), DIM), -1);
    decode(y).forEach((v, j) => expect(v).toBeCloseTo(secret[j], 3)); // the victim's update, exposed

    // Signed: the substituted keys carry no credential from the authority.
    const id = enrol();
    const v2 = advertise(roundId, DIM, rb, id);
    v2.state.index = 1;
    const fakeRoster = { threshold: signedThreshold(n), epochKey: KEY, clients: [{ index: 1, ...v2.message }, ...clients.slice(1)] };
    expect(() => shareKeys(v2.state, fakeRoster, rb, signedPolicy)).toThrow(/credential/);
  });

  /**
   * Two stories, with 2 of 9 phones colluding with the server: phones {1,2,3} are told the target (9) dropped
   * out, so they reveal shares of its masking secret; phones {4,5,6} are told it survived, so they reveal shares
   * of its self mask. With the colluders' shares that is enough of both to strip the target's masks.
   */
  function twoStories(signed: boolean) {
    const { roundId, phones, roster, threshold, u2, masked } = upToMasked(9, signed);
    const target = 9;
    const corrupt = phones.filter((p) => p.idx === 7 || p.idx === 8);
    const told = (p: Phone) => (p.idx <= 3 ? u2.filter((i) => i !== target) : u2);
    const sShares: Share[] = [], bShares: Share[] = [];
    for (const c of corrupt) {
      const h = c.state.held!.find((x) => x.of === target)!;
      sShares.push({ x: c.idx, y: hexToBytes(h.s) });
      bShares.push({ x: c.idx, y: hexToBytes(h.b) });
    }
    const honest = phones.filter((p) => p.idx <= 6);
    const sigsFor = new Map<string, { index: number; sig: string }[]>();
    if (signed) {
      // Every phone signs the story it was told; the colluders sign both.
      for (const p of phones) {
        const stories = corrupt.includes(p) ? [u2, u2.filter((i) => i !== target)] : [told(p)];
        for (const u3 of stories) {
          const key = u3.join(',');
          sigsFor.set(key, [...(sigsFor.get(key) ?? []), { index: p.idx, sig: consistencyCheck(p.state, u3, p.id!).message.sig }]);
        }
      }
    }
    for (const p of honest) {
      const u3 = told(p);
      let state = p.state;
      if (signed) state = consistencyCheck(state, u3, p.id!).state;
      const msg = unmask(state, u3, signed ? { u3, signatures: sigsFor.get(u3.join(','))! } : undefined).message;
      const s = msg.sShares.find((x) => x.of === target);
      const b = msg.bShares.find((x) => x.of === target);
      if (s) sShares.push({ x: p.idx, y: hexToBytes(s.share) });
      if (b) bShares.push({ x: p.idx, y: hexToBytes(b.share) });
    }
    const y = Uint32Array.from(masked.get(target)!);
    addInto(y, prg(shamirCombine(bShares.slice(0, threshold)), DIM), -1);
    const sSk = shamirCombine(sShares.slice(0, threshold));
    for (const r of roster) if (r.index !== target) addInto(y, prg(agree(sSk, hexToBytes(r.sPk), roundId, 'mask'), DIM), target < r.index ? -1 : 1);
    return { recovered: decode(y), truth: phones[target - 1].input };
  }

  it('two stories: unsigned rounds leak one phone’s update; signed rounds refuse to unmask', () => {
    const { recovered, truth } = twoStories(false);
    recovered.forEach((v, j) => expect(v).toBeCloseTo(truth[j], 3));
    expect(() => twoStories(true)).toThrow(/not enough peers confirmed/);
  });
});

describe('anonymous credentials (blind BLS)', () => {
  it('the authority signs without seeing the credential it produces', () => {
    const pending = blindRequest(EPOCH, 2, rb);
    const blindSig = blindSign(authority.secretKey, EPOCH, 2, pending.request.blinded);
    const cred = finishCredential(pending, blindSig, epochKeyStatement(authority.secretKey, EPOCH, 2), authority.publicKey);
    // Everything the authority saw (the blinded point and its reply) differs from what is later shown in a round.
    const authorityView = [pending.request.blinded, blindSig];
    const roundView = JSON.stringify(cred.token);
    for (const v of authorityView) expect(roundView).not.toContain(v);
    expect(verifyToken(cred.token, epochKeyStatement(authority.secretKey, EPOCH, 2))).toBe(true);
  });

  it('a credential only works for its own day and slot', () => {
    const cred = enrol(EPOCH, 0);
    expect(verifyToken(cred.token, epochKeyStatement(authority.secretKey, EPOCH, 1))).toBe(false);
    expect(verifyToken({ ...cred.token, slot: 1 }, epochKeyStatement(authority.secretKey, EPOCH, 1))).toBe(false);
    expect(verifyToken({ ...cred.token, epoch: '2026-12-03' }, epochKeyStatement(authority.secretKey, '2026-12-03', 0))).toBe(false);
  });

  it('two credentials from the same phone share nothing that could link them', () => {
    const a = enrol(EPOCH, 0);
    const b = enrol(EPOCH, 1);
    expect(a.token.ekPk).not.toBe(b.token.ekPk);
    expect(a.token.sig).not.toBe(b.token.sig);
  });

  it('batch verification catches one bad credential among many', () => {
    const tokens = Array.from({ length: 12 }, () => enrol().token);
    expect(verifyTokens(tokens, KEY, rb)).toBe(true);
    const bad = [...tokens];
    bad[7] = { ...bad[7], ekPk: signingKeyPair(rb).publicKey };
    expect(verifyTokens(bad, KEY, rb)).toBe(false);
  });

  it('a phone rejects a credential the authority signed with a different key than the one it published (tagging)', () => {
    const pending = blindRequest(EPOCH, 0, rb);
    const otherKeySig = blindSign(signingKeyPair(rb).secretKey, EPOCH, 0, pending.request.blinded);
    expect(() => finishCredential(pending, otherKeySig, KEY, authority.publicKey)).toThrow(/invalid token/);
  });
});
