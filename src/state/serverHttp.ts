/**
 * Every request to the DEQUAD server goes through here.
 *
 * With EXPO_PUBLIC_OHTTP_RELAY set, requests are encrypted to the server's
 * Oblivious HTTP gateway and sent via a relay run by a third party, so the
 * server never sees this phone's network address and can't link its requests
 * by address. There is no fallback: if the relay is down, requests fail and
 * are retried later, rather than going direct.
 *
 *   EXPO_PUBLIC_OHTTP_RELAY=https://relay.example.org      (POST /ohttp, GET /ohttp-keys)
 *   EXPO_PUBLIC_OHTTP_KEYS=<hex application/ohttp-keys>    (recommended: pins the gateway key)
 *
 * Pinning the key matters: a gateway that handed each phone a different key
 * could tell phones apart by key. Without a pinned key the app fetches it
 * through the relay, which serves one cached copy to everyone.
 */
import { fetch as expoFetch } from 'expo/fetch';
import * as Crypto from 'expo-crypto';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { createOhttpTransport, decodeKeyConfigs, type KeyConfig } from '../core/ohttp';
import { checkLogged, LOG_TRUST } from './transparency';
import type { LogProof } from '../core/transparency/log';

// Read here rather than imported from upload.ts, which imports this module.
const TRIGGER_ENDPOINT = process.env.EXPO_PUBLIC_TRIGGER_ENDPOINT?.replace(/\/+$/, '') || null;
export const OHTTP_RELAY = process.env.EXPO_PUBLIC_OHTTP_RELAY?.replace(/\/+$/, '') || null;
const PINNED_KEYS = process.env.EXPO_PUBLIC_OHTTP_KEYS?.trim() || null;

let keyCache: KeyConfig[] | null = PINNED_KEYS ? decodeKeyConfigs(hexToBytes(PINNED_KEYS)) : null;

async function relayKeys(refresh: boolean): Promise<KeyConfig[]> {
  if (PINNED_KEYS) return keyCache!; // pinned: never replaced at run time
  if (keyCache && !refresh) return keyCache;
  const res = await expoFetch(`${OHTTP_RELAY}/ohttp-keys`, { method: 'GET' });
  if (!res.ok) throw new Error('could not fetch OHTTP keys');
  const bytes = new Uint8Array(await res.arrayBuffer());
  const configs = decodeKeyConfigs(bytes);
  if (LOG_TRUST) await requireLoggedKey(bytes, configs);
  keyCache = configs;
  return keyCache;
}

/**
 * A fetched (unpinned) gateway key is used only if it is the one in the public log: a key made for one phone
 * would let the gateway recognise that phone's requests. The check itself goes through the relay under the
 * fetched key, so it tells the server nothing it couldn't already tell from the key.
 */
async function requireLoggedKey(bytes: Uint8Array, configs: KeyConfig[]) {
  const r = await makeTransport(async () => configs)('GET', '/v1/log/ohttp-key', {}, undefined);
  const b = r.body as { keyConfig?: string; log?: LogProof } | null;
  const keyConfig = bytesToHex(bytes);
  if (r.status !== 200 || b?.keyConfig !== keyConfig || (await checkLogged({ type: 'ohttp-key', keyConfig }, b?.log)) !== 'ok')
    throw new Error('the gateway key is not in the public log');
}

const makeTransport = (keys: (refresh: boolean) => Promise<KeyConfig[]>) =>
  createOhttpTransport({
    relayUrl: `${OHTTP_RELAY}/ohttp`,
    target: TRIGGER_ENDPOINT!,
    keys,
    randomBytes: (n) => Crypto.getRandomBytes(n),
    fetchBytes: async (url, init) => {
      const res = await expoFetch(url, { method: init.method, headers: init.headers, body: init.body as Uint8Array<ArrayBuffer> | undefined });
      return { status: res.status, contentType: res.headers.get('content-type'), bytes: new Uint8Array(await res.arrayBuffer()) };
    },
  });

const transport = OHTTP_RELAY && TRIGGER_ENDPOINT ? makeTransport(relayKeys) : null;

export interface ServerResult {
  status: number;
  body: any;
}

/** Resolves to null when the server (or relay) can't be reached or answers nonsense. */
export async function serverRequest(
  method: 'GET' | 'POST',
  path: string,
  headers: Record<string, string>,
  body?: unknown,
): Promise<ServerResult | null> {
  if (!TRIGGER_ENDPOINT) return null;
  try {
    if (transport) return await transport(method, path, headers, body);
    const res = await fetch(`${TRIGGER_ENDPOINT}${path}`, {
      method,
      cache: 'no-store',
      headers: { ...headers, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let parsed: unknown = null;
    try {
      parsed = await res.json();
    } catch {}
    return { status: res.status, body: parsed };
  } catch {
    return null;
  }
}
