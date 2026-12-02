import { describe, expect, it } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToHex } from '../secagg/crypto';
import {
  auditEntries,
  checkFreshness,
  consistencyProof,
  cosign,
  entryLeafHash,
  inclusionProof,
  leafHash,
  modelEntry,
  rootOf,
  signCheckpoint,
  verifyConsistency,
  verifyInclusion,
  verifyLogged,
  type LogEntry,
} from '../transparency';

const rb = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const keys = () => {
  const sk = bytesToHex(rb(32));
  return { sk, pk: bytesToHex(ed25519.getPublicKey(Uint8Array.from(sk.match(/../g)!.map((h) => parseInt(h, 16))))) };
};
const leaves = (n: number) => Array.from({ length: n }, (_, i) => leafHash(utf8ToBytes(`entry ${i}`)));

describe('Merkle tree (RFC 9162)', () => {
  it('matches the known empty and single-leaf roots', () => {
    expect(bytesToHex(rootOf([]))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    // RFC 6962 test vector: the leaf hash of the empty string.
    expect(bytesToHex(leafHash(new Uint8Array(0)))).toBe('6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d');
  });

  it('proves inclusion of every leaf in every tree up to 20, and nothing else', () => {
    for (let n = 1; n <= 20; n++) {
      const l = leaves(n);
      const root = rootOf(l);
      for (let i = 0; i < n; i++) {
        const p = inclusionProof(l, i);
        expect(verifyInclusion(i, n, l[i], p, root)).toBe(true);
        expect(verifyInclusion(i, n, leafHash(utf8ToBytes('forged')), p, root)).toBe(false);
        if (n > 1) expect(verifyInclusion((i + 1) % n, n, l[i], p, root)).toBe(false);
      }
    }
  });

  it('proves every prefix consistent, and catches rewritten history', () => {
    for (let n = 1; n <= 20; n++) {
      const l = leaves(n);
      for (let m = 1; m <= n; m++) {
        const p = consistencyProof(l, m);
        expect(verifyConsistency(m, n, rootOf(l.slice(0, m)), rootOf(l), p)).toBe(true);
        if (m < n) {
          const rewritten = [...l];
          rewritten[m - 1] = leafHash(utf8ToBytes('rewritten'));
          expect(verifyConsistency(m, n, rootOf(rewritten.slice(0, m)), rootOf(l), p)).toBe(false);
        }
      }
    }
  });
});

describe('transparency log', () => {
  const log = keys();
  const w1 = keys();
  const w2 = keys();
  const trust = { logPk: log.pk, witnesses: [w1.pk, w2.pk], threshold: 2 };
  const entries: LogEntry[] = [
    modelEntry({ version: 1, weights: [0.1, 0.2] }, 'active'),
    { type: 'slot-key', epoch: '2026-12-02', slot: 0, pk: 'aa', sig: 'bb' },
    modelEntry({ version: 2, weights: [0.3, 0.2] }, 'candidate'),
  ];
  const hashes = entries.map(entryLeafHash);
  const cp = signCheckpoint(log.sk, 3, bytesToHex(rootOf(hashes)), 1_000);
  const proofFor = (i: number, cosigners = [w1, w2]) => ({
    checkpoint: cp,
    cosignatures: cosigners.map((w) => cosign(w.sk, log.pk, cp)),
    index: i,
    proof: inclusionProof(hashes, i).map(bytesToHex),
  });

  it('accepts a logged entry only with enough witness cosignatures', () => {
    expect(verifyLogged(entries[2], proofFor(2), trust)).toBe(true);
    expect(verifyLogged(entries[2], proofFor(2, [w1]), trust)).toBe(false);
    expect(verifyLogged(entries[2], proofFor(2, [w1, w1]), trust)).toBe(false); // same witness twice
    expect(verifyLogged(entries[2], proofFor(2, [w1, keys()]), trust)).toBe(false); // unknown witness
    expect(verifyLogged(entries[2], proofFor(2), { ...trust, threshold: 1 })).toBe(true);
  });

  it('refuses entries that are not in the log, or a checkpoint the log did not sign', () => {
    const oneOff = modelEntry({ version: 2, weights: [9, 9] }, 'candidate');
    expect(verifyLogged(oneOff, proofFor(2), trust)).toBe(false);
    const forged = { ...proofFor(2), checkpoint: { ...cp, size: 4 } };
    expect(verifyLogged(entries[2], forged, trust)).toBe(false);
    expect(verifyLogged(entries[2], undefined, trust)).toBe(false);
  });

  it('spots rollbacks, forks and conflicting entries', () => {
    expect(checkFreshness(null, cp)).toBe('ok');
    expect(checkFreshness({ size: 3, root: cp.root }, cp)).toBe('ok');
    expect(checkFreshness({ size: 4, root: cp.root }, cp)).toBe('rollback');
    expect(checkFreshness({ size: 3, root: '00'.repeat(32) }, cp)).toBe('fork');
    expect(auditEntries(entries)).toEqual([]);
    expect(
      auditEntries([...entries, { type: 'slot-key', epoch: '2026-12-02', slot: 0, pk: 'cc', sig: 'dd' }, modelEntry({ version: 1, weights: [5] }, 'active')]),
    ).toEqual(['two different keys for round slot 0 on 2026-12-02', 'two different sets of weights for model v1']);
  });
});
