/**
 * Oblivious HTTP gateway (RFC 9458), mounted on the aggregation server.
 *
 * Phones encrypt each request to this gateway's key and send it through a
 * relay run by someone else. Here we decrypt it, run it against this same app
 * (and nothing else: the gateway is not an open proxy), and encrypt the reply.
 * The relay sees addresses but not content; we see content but only the
 * relay's address.
 */
import { randomBytes as nodeRandom } from 'node:crypto';
import { x25519 } from '@noble/curves/ed25519.js';
import type { Context, Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import {
  encodeKeyConfigs,
  gatewayKeyConfig,
  KEY_PROBLEM,
  KEYS_MEDIA_TYPE,
  KeyMismatchError,
  openRequest,
  REQUEST_MEDIA_TYPE,
  RESPONSE_MEDIA_TYPE,
  sealResponse,
  type GatewayKey,
} from '../../src/core/ohttp/ohttp';
import { rateLimiter } from './app';

const rb = (n: number) => new Uint8Array(nodeRandom(n));
/** Only these inner request headers reach the app: nothing that could carry an address or a cookie. */
const INNER_HEADERS = new Set(['authorization', 'content-type', 'accept', 'x-round-token']);
const MAX_REQUEST = 64 * 1024;

export function gatewayKeyFrom(k: { keyId: number; secretKey: string }): GatewayKey {
  const secretKey = Uint8Array.from(Buffer.from(k.secretKey, 'hex'));
  return { keyId: k.keyId, keyPair: { secretKey, publicKey: x25519.getPublicKey(secretKey) } };
}

/** The application/ohttp-keys payload to pin in the app build (hex). */
export const keyConfigHex = (k: { keyId: number; secretKey: string }) =>
  Buffer.from(encodeKeyConfigs([gatewayKeyConfig(gatewayKeyFrom(k))])).toString('hex');

export function mountGateway(
  app: Hono,
  o: { key: { keyId: number; secretKey: string }; rateLimitPerMinute: number; keyOf: (c: Context) => string; now: () => Date },
) {
  const key = gatewayKeyFrom(o.key);
  const configs = encodeKeyConfigs([gatewayKeyConfig(key)]);
  const allow = rateLimiter(o.rateLimitPerMinute);

  app.get('/ohttp-keys', () => new Response(configs as Uint8Array<ArrayBuffer>, { headers: { 'content-type': KEYS_MEDIA_TYPE, 'cache-control': 'public, max-age=86400' } }));

  app.post(
    '/ohttp',
    bodyLimit({ maxSize: MAX_REQUEST, onError: (c) => c.json({ error: 'payload too large' }, 413) }),
    async (c) => {
      if (!allow(o.keyOf(c), o.now().getTime())) return c.json({ error: 'rate limited' }, 429);
      if (c.req.header('content-type') !== REQUEST_MEDIA_TYPE) return c.json({ error: `content-type must be ${REQUEST_MEDIA_TYPE}` }, 415);
      let opened;
      try {
        opened = openRequest(key, new Uint8Array(await c.req.arrayBuffer()));
      } catch (e) {
        if (e instanceof KeyMismatchError)
          return new Response(JSON.stringify({ type: KEY_PROBLEM, title: 'key identifier unknown' }), {
            status: 422,
            headers: { 'content-type': 'application/problem+json' },
          });
        return c.json({ error: 'could not decrypt request' }, 400);
      }
      const { request: r, context } = opened;
      let status: number;
      let ct = 'application/json';
      let body: Uint8Array;
      const allowed = (r.method === 'GET' || r.method === 'POST') && r.path.startsWith('/v1/') && !r.path.includes('..');
      if (!allowed) {
        status = 403;
        body = new TextEncoder().encode(JSON.stringify({ error: 'not available through the gateway' }));
      } else {
        const headers = new Headers();
        for (const [n, v] of r.headers) if (INNER_HEADERS.has(n)) headers.append(n, v);
        const inner = new Request(`http://gateway.internal${r.path}`, {
          method: r.method,
          headers,
          body: r.method === 'POST' ? (r.body as Uint8Array<ArrayBuffer>) : undefined,
        });
        const res = await app.fetch(inner, { ohttp: true });
        status = res.status;
        ct = res.headers.get('content-type') ?? ct;
        body = new Uint8Array(await res.arrayBuffer());
      }
      const out = sealResponse(context, { status, headers: [['content-type', ct]], body }, rb);
      return new Response(out as Uint8Array<ArrayBuffer>, { status: 200, headers: { 'content-type': RESPONSE_MEDIA_TYPE, 'cache-control': 'no-store' } });
    },
  );
}
