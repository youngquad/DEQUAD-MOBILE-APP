/**
 * Public transparency log for everything phones are asked to trust.
 *
 * The risk is a server (or enrolment authority) that shows DIFFERENT things
 * to different phones: a model tuned to single out one student, or a round
 * key issued to just one phone so its "anonymous" credentials identify it.
 * Signatures alone can't stop that, because the server signs whatever it
 * likes. So the server appends every model release, every candidate sent for
 * a fairness audit, every round's slot key and its OHTTP key to an
 * append-only Merkle log (as in Certificate Transparency, RFC 9162), and:
 *
 *  - publishes a signed checkpoint (size, root) of the log;
 *  - independent WITNESSES (e.g. the students' union, the relay operator, an
 *    external auditor) cosign a checkpoint only after checking it extends the
 *    last one they signed, so the log can't fork without them noticing;
 *  - phones accept a model or slot key only with a proof that it is in a
 *    checkpoint cosigned by enough of the witnesses built into the app;
 *  - anyone can read the whole log and check that each slot and model
 *    version appears once (`auditEntries`).
 *
 * A phone that is shown a one-off model or key would need a log entry that
 * every auditor can see, so targeting becomes public instead of silent.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes } from '../secagg/crypto';
import { leafHash, verifyInclusion } from './merkle';

export const LOG_ORIGIN = 'dequad-transparency-log-v1';

export type LogEntry =
  | { type: 'model'; version: number; status: 'active' | 'candidate'; weightsHash: string }
  | { type: 'slot-key'; epoch: string; slot: number; pk: string; sig: string }
  | { type: 'ohttp-key'; keyConfig: string };

/** Canonical bytes: JSON with keys sorted (entries are flat). */
export function entryBytes(e: LogEntry): Uint8Array {
  const o = e as unknown as Record<string, unknown>;
  return utf8ToBytes(JSON.stringify(Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]]))));
}
export const entryLeafHash = (e: LogEntry) => leafHash(entryBytes(e));

export const weightsHash = (weights: number[]) => bytesToHex(sha256(utf8ToBytes(JSON.stringify(weights))));
export const modelEntry = (m: { version: number; weights: number[] }, status: 'active' | 'candidate'): LogEntry => ({
  type: 'model',
  version: m.version,
  status,
  weightsHash: weightsHash(m.weights),
});

export interface Checkpoint {
  origin: string;
  size: number;
  /** Merkle root, hex. */
  root: string;
  /** Milliseconds since the epoch. */
  timestamp: number;
  /** The log's Ed25519 signature. */
  sig: string;
}
export interface Cosignature {
  witness: string;
  sig: string;
}
export interface CosignedCheckpoint {
  checkpoint: Checkpoint;
  cosignatures: Cosignature[];
}
/** What a phone receives alongside something it must trust. */
export interface LogProof extends CosignedCheckpoint {
  index: number;
  /** Inclusion proof, hex hashes. */
  proof: string[];
}

const checkpointMessage = (c: Omit<Checkpoint, 'sig'>) => utf8ToBytes(`dequad-log-checkpoint-v1|${c.origin}|${c.size}|${c.root}|${c.timestamp}`);
const cosignMessage = (logPk: string, c: Omit<Checkpoint, 'sig'>) =>
  utf8ToBytes(`dequad-log-cosign-v1|${logPk}|${c.origin}|${c.size}|${c.root}|${c.timestamp}`);

const verifySig = (sig: unknown, msg: Uint8Array, pk: string) => {
  try {
    return typeof sig === 'string' && /^[0-9a-f]{128}$/.test(sig) && ed25519.verify(hexToBytes(sig), msg, hexToBytes(pk));
  } catch {
    return false;
  }
};

export function signCheckpoint(logSecretKey: string, size: number, root: string, timestamp: number): Checkpoint {
  const c = { origin: LOG_ORIGIN, size, root, timestamp };
  return { ...c, sig: bytesToHex(ed25519.sign(checkpointMessage(c), hexToBytes(logSecretKey))) };
}
export const verifyCheckpointSig = (c: Checkpoint, logPk: string) =>
  typeof c === 'object' &&
  c !== null &&
  c.origin === LOG_ORIGIN &&
  Number.isSafeInteger(c.size) &&
  c.size >= 0 &&
  typeof c.root === 'string' &&
  /^[0-9a-f]{64}$/.test(c.root) &&
  Number.isSafeInteger(c.timestamp) &&
  verifySig(c.sig, checkpointMessage(c), logPk);

export function cosign(witnessSecretKey: string, logPk: string, c: Checkpoint): Cosignature {
  return {
    witness: bytesToHex(ed25519.getPublicKey(hexToBytes(witnessSecretKey))),
    sig: bytesToHex(ed25519.sign(cosignMessage(logPk, c), hexToBytes(witnessSecretKey))),
  };
}
export const verifyCosignature = (s: Cosignature, logPk: string, c: Checkpoint) =>
  typeof s?.witness === 'string' && /^[0-9a-f]{64}$/.test(s.witness) && verifySig(s.sig, cosignMessage(logPk, c), s.witness);

/** What a phone build trusts: the log's key, the witnesses' keys, and how many must have cosigned. */
export interface LogTrust {
  logPk: string;
  witnesses: string[];
  threshold: number;
}

export function verifyCosigned(cc: CosignedCheckpoint, trust: LogTrust): boolean {
  if (!cc || !verifyCheckpointSig(cc.checkpoint, trust.logPk) || !Array.isArray(cc.cosignatures)) return false;
  const good = new Set(
    cc.cosignatures.filter((s) => trust.witnesses.includes(s?.witness) && verifyCosignature(s, trust.logPk, cc.checkpoint)).map((s) => s.witness),
  );
  return good.size >= trust.threshold;
}

/** Is `entry` in a checkpoint the trusted witnesses cosigned? */
export function verifyLogged(entry: LogEntry, p: LogProof | undefined, trust: LogTrust): boolean {
  if (!p || !verifyCosigned(p, trust)) return false;
  if (!Array.isArray(p.proof) || !p.proof.every((h) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h))) return false;
  return verifyInclusion(p.index, p.checkpoint.size, entryLeafHash(entry), p.proof.map(hexToBytes), hexToBytes(p.checkpoint.root));
}

/**
 * The phone's memory of the newest checkpoint it accepted. A smaller one later is a rollback; the same size
 * with a different root is a fork. Either way the phone refuses it (and keeps the evidence).
 */
export interface SeenCheckpoint {
  size: number;
  root: string;
}
export function checkFreshness(seen: SeenCheckpoint | null, c: Checkpoint): 'ok' | 'rollback' | 'fork' {
  if (!seen) return 'ok';
  if (c.size < seen.size) return 'rollback';
  if (c.size === seen.size && c.root !== seen.root) return 'fork';
  return 'ok';
}

/** Auditor's check over the full log: each slot has one key, each model version one set of weights per status. */
export function auditEntries(entries: LogEntry[]): string[] {
  const problems: string[] = [];
  const slots = new Map<string, string>();
  const models = new Map<string, string>();
  for (const e of entries) {
    if (e.type === 'slot-key') {
      const k = `${e.epoch}#${e.slot}`;
      if (slots.has(k) && slots.get(k) !== e.pk) problems.push(`two different keys for round slot ${e.slot} on ${e.epoch}`);
      slots.set(k, e.pk);
    } else if (e.type === 'model') {
      const k = `${e.version}`;
      if (models.has(k) && models.get(k) !== e.weightsHash) problems.push(`two different sets of weights for model v${e.version}`);
      models.set(k, e.weightsHash);
    }
  }
  return problems;
}
