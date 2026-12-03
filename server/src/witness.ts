/**
 * A transparency-log witness.
 *
 * Run by someone other than the university's server team (the students' union,
 * the OHTTP relay operator, an external auditor). It remembers the last
 * checkpoint it cosigned, and cosigns a new one only if the log's signature is
 * good and a consistency proof shows the new tree extends the old one. So the
 * log can never show two different histories without a witness refusing, and
 * phones (which need cosignatures from witnesses built into the app) refuse
 * anything outside the history the witnesses saw.
 */
import { bytesToHex, hexToBytes } from '../../src/core/secagg/crypto';
import { cosign, verifyCheckpointSig, type Checkpoint } from '../../src/core/transparency/log';
import { verifyConsistency } from '../../src/core/transparency/merkle';
import { ed25519 } from '@noble/curves/ed25519.js';

export interface WitnessState {
  size: number;
  root: string;
  timestamp: number;
}

export type WitnessResult =
  | { ok: true; state: WitnessState; cosigned: boolean }
  /** `alarm` means the log misbehaved (rollback, fork, bad proof): publish it, don't just retry. */
  | { ok: false; state: WitnessState | null; error: string; alarm: boolean };

export interface WitnessDeps {
  logUrl: string;
  /** The log's public key, pinned out of band. */
  logPk: string;
  secretKey: string;
  fetch?: typeof fetch;
}

export const witnessPublicKey = (secretKey: string) => bytesToHex(ed25519.getPublicKey(hexToBytes(secretKey)));

export async function witnessOnce(deps: WitnessDeps, state: WitnessState | null): Promise<WitnessResult> {
  const f = deps.fetch ?? fetch;
  const fail = (error: string, alarm = false): WitnessResult => ({ ok: false, state, error, alarm });
  let cp: Checkpoint;
  try {
    const r = await f(`${deps.logUrl}/v1/log/checkpoint`);
    if (!r.ok) return fail(`checkpoint: HTTP ${r.status}`);
    cp = ((await r.json()) as { checkpoint: Checkpoint }).checkpoint;
  } catch (e) {
    return fail(`checkpoint: ${(e as Error).message}`);
  }
  if (!verifyCheckpointSig(cp, deps.logPk)) return fail('checkpoint signature is invalid', true);
  if (state) {
    if (cp.size < state.size) return fail(`rollback: log shrank from ${state.size} to ${cp.size}`, true);
    if (cp.timestamp < state.timestamp) return fail('checkpoint is older than the last one cosigned', true);
    if (cp.size === state.size) {
      if (cp.root !== state.root) return fail(`fork: two roots for size ${cp.size}`, true);
    } else if (state.size > 0) {
      let proof: string[];
      try {
        const r = await f(`${deps.logUrl}/v1/log/consistency?from=${state.size}&to=${cp.size}`);
        if (!r.ok) return fail(`consistency: HTTP ${r.status}`);
        proof = ((await r.json()) as { proof: string[] }).proof;
      } catch (e) {
        return fail(`consistency: ${(e as Error).message}`);
      }
      if (
        !Array.isArray(proof) ||
        !proof.every((h) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h)) ||
        !verifyConsistency(state.size, cp.size, hexToBytes(state.root), hexToBytes(cp.root), proof.map(hexToBytes))
      )
        return fail(`the log at size ${cp.size} does not extend the one cosigned at size ${state.size}`, true);
    }
  }
  const next = { size: cp.size, root: cp.root, timestamp: cp.timestamp };
  if (state && state.size === cp.size && state.timestamp === cp.timestamp) return { ok: true, state: next, cosigned: false };
  try {
    const r = await f(`${deps.logUrl}/v1/log/cosign`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ size: cp.size, ...cosign(deps.secretKey, deps.logPk, cp) }),
    });
    if (r.status !== 201) return { ok: false, state: next, error: `cosign: HTTP ${r.status}`, alarm: false };
  } catch (e) {
    return { ok: false, state: next, error: `cosign: ${(e as Error).message}`, alarm: false };
  }
  return { ok: true, state: next, cosigned: true };
}
