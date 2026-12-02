/**
 * Uploads queued, already-privatised triggers to the trigger server.
 *
 * Configure at build time:
 *   EXPO_PUBLIC_TRIGGER_ENDPOINT=https://triggers.example.ac.uk
 *   EXPO_PUBLIC_INGEST_KEY=...
 * The ingest key ships inside the app, so treat it as an anti-spam token, not
 * a secret. It can only submit triggers; it can never read aggregates.
 */
import type { NudgeTrigger } from '../core/types';
import type { OutboxItem } from './store';

export const TRIGGER_ENDPOINT = process.env.EXPO_PUBLIC_TRIGGER_ENDPOINT?.replace(/\/+$/, '') || null;
const INGEST_KEY = process.env.EXPO_PUBLIC_INGEST_KEY ?? '';
const MAX_BATCH = 10;

export interface UploadResult {
  /** Outbox ids that can be removed: accepted, or permanently rejected (e.g. week too old). */
  done: string[];
  /** True if the server asked us to back off or was unreachable. */
  retryLater: boolean;
}

export async function uploadTriggers(items: OutboxItem[]): Promise<UploadResult> {
  const triggers = items.filter((i) => i.kind === 'trigger').slice(0, MAX_BATCH);
  if (!TRIGGER_ENDPOINT || triggers.length === 0) return { done: [], retryLater: false };

  try {
    const res = await fetch(`${TRIGGER_ENDPOINT}/v1/triggers`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${INGEST_KEY}` },
      body: JSON.stringify({ triggers: triggers.map((t) => t.payload as NudgeTrigger) }),
    });
    if (res.status === 202) return { done: triggers.map((t) => t.id), retryLater: false };
    // 400/422: this batch will never be accepted (stale week, schema change). Drop rather than retry forever.
    if (res.status === 400 || res.status === 422) return { done: triggers.map((t) => t.id), retryLater: false };
    return { done: [], retryLater: true };
  } catch {
    return { done: [], retryLater: true };
  }
}
