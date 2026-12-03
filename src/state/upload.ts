/**
 * Talks to the DEQUAD server: uploads privatised triggers and noised model
 * updates, and downloads the current shared model.
 *
 * Configure at build time:
 *   EXPO_PUBLIC_TRIGGER_ENDPOINT=https://dequad.example.ac.uk
 *   EXPO_PUBLIC_INGEST_KEY=...
 *   EXPO_PUBLIC_SECAGG_AUTHORITY_KEY=...   (optional: signed secure aggregation)
 *   EXPO_PUBLIC_ENROL_ENDPOINT=https://enrol.dequad.example.ac.uk   (with the key above: students must sign in)
 *   EXPO_PUBLIC_OHTTP_RELAY=https://relay.example.org      (optional: hide the phone's address; see serverHttp.ts)
 *   EXPO_PUBLIC_OHTTP_KEYS=...                              (the gateway key config to pin)
 * The ingest key ships inside the app, so treat it as an anti-spam token, not
 * a secret. It can submit data and fetch the model; it can never read aggregates.
 */
import { isValidModel, safeDpPolicy, type DpConfig } from '../core/federated';
import type { RiskModel } from '../core/risk';
import type { FederatedUpdate, NudgeTrigger } from '../core/types';
import { serverRequest } from './serverHttp';
import { checkLogged } from './transparency';
import { modelEntry, type LogProof } from '../core/transparency/log';
import type { OutboxItem } from './store';

export const TRIGGER_ENDPOINT = process.env.EXPO_PUBLIC_TRIGGER_ENDPOINT?.replace(/\/+$/, '') || null;
export const INGEST_KEY = process.env.EXPO_PUBLIC_INGEST_KEY ?? '';
/**
 * Pinned public key of the enrolment authority. When set, the app runs the
 * malicious-server version of secure aggregation and NEVER sends a plain update,
 * whatever the server says (so a compromised server can't downgrade it).
 */
export const AUTHORITY_PK = process.env.EXPO_PUBLIC_SECAGG_AUTHORITY_KEY?.trim().toLowerCase() || null;
export const ENROL_ENDPOINT = process.env.EXPO_PUBLIC_ENROL_ENDPOINT?.replace(/\/+$/, '') || null;

const headers = { authorization: `Bearer ${INGEST_KEY}` };

export interface UploadResult {
  /** Outbox ids that can be removed: accepted, or permanently rejected. */
  done: string[];
  /** The server asked us to back off, or was unreachable. */
  retryLater: boolean;
  /** The server has a newer model than the one these updates were computed against. */
  modelStale?: boolean;
}

async function post(path: string, body: unknown): Promise<number | null> {
  return (await serverRequest('POST', path, headers, body))?.status ?? null;
}

export async function uploadTriggers(items: OutboxItem[]): Promise<UploadResult> {
  const batch = items.filter((i) => i.kind === 'trigger').slice(0, 10);
  if (!TRIGGER_ENDPOINT || batch.length === 0) return { done: [], retryLater: false };
  const status = await post('/v1/triggers', { triggers: batch.map((t) => t.payload as NudgeTrigger) });
  const ids = batch.map((t) => t.id);
  if (status === 202) return { done: ids, retryLater: false };
  // 400/422: this batch will never be accepted (stale week, schema change). Drop rather than retry forever.
  if (status === 400 || status === 422) return { done: ids, retryLater: false };
  return { done: [], retryLater: true };
}

export async function uploadModelUpdates(items: OutboxItem[]): Promise<UploadResult> {
  const batch = items.filter((i) => i.kind === 'federated_update').slice(0, 5);
  if (!TRIGGER_ENDPOINT || batch.length === 0) return { done: [], retryLater: false };
  const status = await post('/v1/model-updates', { updates: batch.map((u) => u.payload as FederatedUpdate) });
  const ids = batch.map((u) => u.id);
  if (status === 202) return { done: ids, retryLater: false };
  if (status === 409) return { done: ids, retryLater: false, modelStale: true }; // computed against an old model
  if (status === 400 || status === 422) return { done: ids, retryLater: false };
  return { done: [], retryLater: true }; // 429, 503 (round full), network
}

export type Aggregation = 'plain' | 'secure';

export async function fetchModel(): Promise<{
  model: RiskModel;
  dp: DpConfig;
  aggregation: Aggregation;
  /** A candidate the server wants phones to audit for fairness, if any. */
  audit: RiskModel | null;
} | null> {
  if (!TRIGGER_ENDPOINT) return null;
  try {
    const res = await serverRequest('GET', '/v1/model', headers);
    if (!res || res.status !== 200 || !res.body) return null;
    const body = res.body as {
      version?: unknown;
      weights?: unknown;
      dp?: unknown;
      aggregation?: unknown;
      audit?: unknown;
      log?: LogProof;
      auditLog?: LogProof;
    };
    const model = { version: body.version, weights: body.weights };
    if (!isValidModel(model)) return null;
    // With a transparency log, use only models every auditor can see: never a one-off.
    if ((await checkLogged(modelEntry(model, 'active'), body.log)) !== 'ok') return null;
    let audit = isValidModel(body.audit) && body.audit.version > model.version ? body.audit : null;
    if (audit && (await checkLogged(modelEntry(audit, 'candidate'), body.auditLog)) !== 'ok') audit = null;
    return { model, dp: safeDpPolicy(body.dp), aggregation: body.aggregation === 'secure' ? 'secure' : 'plain', audit };
  } catch {
    return null;
  }
}
