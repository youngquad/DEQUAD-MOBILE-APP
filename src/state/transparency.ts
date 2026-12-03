/**
 * The phone's side of the transparency log (src/core/transparency).
 *
 *   EXPO_PUBLIC_LOG_KEY=<hex>                      the log's Ed25519 public key
 *   EXPO_PUBLIC_LOG_WITNESSES=<hex>,<hex>,...      witnesses' public keys
 *   EXPO_PUBLIC_LOG_WITNESS_THRESHOLD=2            how many must cosign (default: all of them)
 *
 * When set, the phone uses a model, audits a candidate, joins a signed round
 * or trusts a fetched OHTTP key only with a proof that it is in a checkpoint
 * the witnesses cosigned. It remembers the largest checkpoint it has accepted,
 * and treats a different root for the same size as proof the log forked.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import { checkFreshness, verifyLogged, type LogEntry, type LogProof, type LogTrust, type SeenCheckpoint } from '../core/transparency/log';

const hexList = (v: string | undefined) =>
  (v ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => /^[0-9a-f]{64}$/.test(s));

const LOG_PK = process.env.EXPO_PUBLIC_LOG_KEY?.trim().toLowerCase();
const WITNESSES = hexList(process.env.EXPO_PUBLIC_LOG_WITNESSES);
const THRESHOLD = Number(process.env.EXPO_PUBLIC_LOG_WITNESS_THRESHOLD ?? WITNESSES.length);

/** Null when this build doesn't use the log. A log with no witnesses would only prove the server signed it, so needs ≥ 1. */
export const LOG_TRUST: LogTrust | null =
  LOG_PK && /^[0-9a-f]{64}$/.test(LOG_PK) && WITNESSES.length > 0
    ? { logPk: LOG_PK, witnesses: WITNESSES, threshold: Math.min(WITNESSES.length, Math.max(1, THRESHOLD || 1)) }
    : null;

const SEEN_KEY = 'dequad.log.seen.v1';
const FORK_KEY = 'dequad.log.fork.v1';

export type LogCheck = 'ok' | 'not-logged' | 'fork';

/** Is this entry in the cosigned log (and the checkpoint consistent with what this phone saw before)? */
export async function checkLogged(entry: LogEntry, proof: LogProof | undefined): Promise<LogCheck> {
  if (!LOG_TRUST) return 'ok';
  // Once shown a forked log, trust nothing new from it: the evidence stays until "Delete everything".
  if (await forkEvidence()) return 'fork';
  if (!verifyLogged(entry, proof, LOG_TRUST)) return 'not-logged';
  const cp = proof!.checkpoint;
  let seen: SeenCheckpoint | null = null;
  try {
    seen = JSON.parse((await AsyncStorage.getItem(SEEN_KEY)) ?? 'null');
  } catch {}
  // An older (smaller) cosigned checkpoint is fine: the entry was in the log then. Same size, other root is not.
  if (checkFreshness(seen, cp) === 'fork') {
    await AsyncStorage.setItem(FORK_KEY, JSON.stringify({ seen, shown: { size: cp.size, root: cp.root }, at: new Date().toISOString() }));
    return 'fork';
  }
  if (!seen || cp.size > seen.size) await AsyncStorage.setItem(SEEN_KEY, JSON.stringify({ size: cp.size, root: cp.root }));
  return 'ok';
}

/** Evidence of a forked log, if this phone ever saw one (shown on the Privacy screen). */
export async function forkEvidence(): Promise<string | null> {
  return AsyncStorage.getItem(FORK_KEY).catch(() => null);
}
