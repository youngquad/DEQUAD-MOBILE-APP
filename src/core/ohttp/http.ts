/**
 * An HTTP client that sends every request through an OHTTP relay.
 * Platform-free: the byte-level fetch and randomness are injected.
 */
import { utf8ToBytes } from '@noble/hashes/utils.js';
import type { RandomBytes } from './hpke';
import { KEY_PROBLEM, openResponse, REQUEST_MEDIA_TYPE, RESPONSE_MEDIA_TYPE, sealRequest, type KeyConfig } from './ohttp';

export interface ByteResponse {
  status: number;
  contentType: string | null;
  bytes: Uint8Array;
}
export type FetchBytes = (
  url: string,
  init: { method: 'GET' | 'POST'; headers: Record<string, string>; body?: Uint8Array },
) => Promise<ByteResponse>;

export interface OhttpTransportOptions {
  /** The relay's OHTTP endpoint, e.g. https://relay.example.org/ohttp. */
  relayUrl: string;
  /** The target the gateway should see, e.g. https://dequad.example.ac.uk (scheme and authority only). */
  target: string;
  /** Key configs: pinned in the app build, or fetched through the relay. `refresh` asks for a new copy. */
  keys(refresh: boolean): Promise<KeyConfig[]>;
  fetchBytes: FetchBytes;
  randomBytes: RandomBytes;
}

export interface JsonResult {
  status: number;
  body: unknown;
}

/** Thrown for anything that isn't a valid answer from the gateway. Callers treat it like being offline. */
export class OhttpTransportError extends Error {}

export function createOhttpTransport(o: OhttpTransportOptions) {
  const target = new URL(o.target);
  async function once(method: 'GET' | 'POST', path: string, headers: Record<string, string>, body: unknown, refresh: boolean) {
    const configs = await o.keys(refresh);
    const { message, context } = sealRequest(
      configs,
      {
        method,
        scheme: target.protocol.replace(':', ''),
        authority: target.host,
        path,
        headers: Object.entries({ ...headers, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }).map(
          ([k, v]) => [k.toLowerCase(), v] as [string, string],
        ),
        body: body === undefined ? new Uint8Array(0) : utf8ToBytes(JSON.stringify(body)),
      },
      o.randomBytes,
    );
    // Only the media type goes to the relay: no cookies, no credentials, nothing that identifies the phone.
    const res = await o.fetchBytes(o.relayUrl, { method: 'POST', headers: { 'content-type': REQUEST_MEDIA_TYPE }, body: message });
    return { res, context };
  }

  return async function request(
    method: 'GET' | 'POST',
    path: string,
    headers: Record<string, string> = {},
    body?: unknown,
  ): Promise<JsonResult> {
    let { res, context } = await once(method, path, headers, body, false);
    if (res.status !== 200 && res.contentType?.startsWith('application/problem+json')) {
      const problem = (() => {
        try {
          return JSON.parse(new TextDecoder().decode(res.bytes)) as { type?: string };
        } catch {
          return {};
        }
      })();
      // The gateway rotated its key: get the current config and try once more.
      if (problem.type === KEY_PROBLEM) ({ res, context } = await once(method, path, headers, body, true));
    }
    if (res.status !== 200 || !res.contentType?.startsWith(RESPONSE_MEDIA_TYPE))
      throw new OhttpTransportError(`relay or gateway answered ${res.status}`);
    let inner;
    try {
      inner = openResponse(context, res.bytes);
    } catch {
      throw new OhttpTransportError('could not decrypt the response');
    }
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(new TextDecoder().decode(inner.body));
    } catch {}
    return { status: inner.status, body: parsed };
  };
}
