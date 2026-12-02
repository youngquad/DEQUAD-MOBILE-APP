import { randomBytes as nodeRandom } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Aes128Gcm, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core';
import { Chacha20Poly1305 } from '@hpke/chacha20poly1305';
import { createOhttpClient, createOhttpGateway, createOhttpGatewayHandler, createStandardEncoding, ohttpFetch } from '@hpke/ohttp';
import { createApp } from '../src/app';
import { loadConfig, type Config } from '../src/config';
import { openStore } from '../src/db';
import { openModelStore } from '../src/modelStore';
import { openSecAgg } from '../src/secagg';
import { createRelayApp, jitterDelay, loadRelayConfig } from '../src/relay';
import { clientUpdate } from '../../src/core/federated';
import { gaussian, mulberry32 } from '../../src/core/privacy';
import { DEFAULT_MODEL, MODEL_DIM } from '../../src/core/risk';
import { newSession, step, type Http } from '../../src/core/secagg/session';
import {
  createOhttpTransport,
  decodeKeyConfigs,
  decodeRequest,
  decodeResponse,
  encodeRequest,
  encodeResponse,
  padTo,
  type FetchBytes,
} from '../../src/core/ohttp';

const rb = (n: number) => new Uint8Array(nodeRandom(n));
const NOW = Date.UTC(2026, 11, 2, 12);
const INGEST = 'ingest-k';

function aggregationServer(over: Partial<Config> = {}, keyId = 1) {
  let clock = NOW;
  const now = () => new Date(clock);
  const config: Config = {
    ...loadConfig({ INGEST_KEYS: INGEST, STAFF_KEYS: 'staff-k', FL_MODE: 'secure', OHTTP_KEY: nodeRandom(32).toString('hex'), OHTTP_KEY_ID: String(keyId) }),
    rateLimitPerMinute: 1e6,
    roundSize: 10,
    secaggMinClients: 10,
    ...over,
  };
  const models = openModelStore(':memory:');
  const secagg = openSecAgg(':memory:', { config, models, now });
  const app = createApp({ config, store: openStore(':memory:'), models, secagg, now, clientKey: () => 'relay-address' });
  return { app, models, secagg, config, tick: (s: number) => (clock += s * 1000) };
}

/** A relay in front of the gateway, recording everything it handles. */
function relayFor(gateway: { app: { request: (u: string, i?: RequestInit) => Response | Promise<Response> } }) {
  const seen = { toGateway: [] as { headers: Record<string, string>; body: Uint8Array }[], fromGateway: [] as Uint8Array[] };
  const app = createRelayApp({
    config: { ...loadRelayConfig({ RELAY_GATEWAY_URL: 'https://dequad.example.ac.uk/ohttp' }), rateLimitPerMinute: 1e6, jitterMeanMs: 0 },
    clientKey: () => 'phone',
    fetch: async (url, init) => {
      if (init?.body) seen.toGateway.push({ headers: Object.fromEntries(new Headers(init.headers).entries()), body: new Uint8Array(init.body as ArrayBuffer) });
      const res = await gateway.app.request(new URL(url).pathname, init);
      const copy = res.clone();
      seen.fromGateway.push(new Uint8Array(await copy.arrayBuffer()));
      return res;
    },
  });
  return { app, seen };
}

const bytesVia = (app: { request: (u: string, i?: RequestInit) => Response | Promise<Response> }): FetchBytes => async (url, init) => {
  const res = await app.request(new URL(url).pathname, { method: init.method, headers: init.headers, body: init.body as Uint8Array<ArrayBuffer> });
  return { status: res.status, contentType: res.headers.get('content-type'), bytes: new Uint8Array(await res.arrayBuffer()) };
};

function phoneVia(relay: ReturnType<typeof relayFor>, pinned?: Uint8Array) {
  const fetchBytes = bytesVia(relay.app);
  let keyFetches = 0;
  const transport = createOhttpTransport({
    relayUrl: 'https://relay.example.org/ohttp',
    target: 'https://dequad.example.ac.uk',
    randomBytes: rb,
    fetchBytes,
    keys: async (refresh) => {
      if (pinned && !refresh) return decodeKeyConfigs(pinned);
      keyFetches++;
      const r = await fetchBytes('https://relay.example.org/ohttp-keys', { method: 'GET', headers: {} });
      return decodeKeyConfigs(r.bytes);
    },
  });
  const http: Http = {
    get: (p, t) => transport('GET', p, { authorization: `Bearer ${INGEST}`, ...(t ? { 'x-round-token': t } : {}) }).catch(() => null),
    post: (p, b, t) => transport('POST', p, { authorization: `Bearer ${INGEST}`, ...(t ? { 'x-round-token': t } : {}) }, b).catch(() => null),
  };
  return { transport, http, keyFetches: () => keyFetches };
}

afterEach(() => vi.unstubAllGlobals());

describe('binary HTTP', () => {
  it('round-trips requests and responses, padded to coarse sizes', () => {
    const req = { method: 'POST', scheme: 'https', authority: 'a.example', path: '/v1/x?y=1', headers: [['content-type', 'application/json']] as [string, string][], body: new TextEncoder().encode('{"a":1}') };
    const enc = encodeRequest(req);
    expect(enc.length).toBe(1024);
    expect(decodeRequest(enc)).toEqual(req);
    const res = { status: 425, headers: [['content-type', 'application/json']] as [string, string][], body: new Uint8Array(3000) };
    const r = encodeResponse(res);
    expect(r.length).toBe(4096);
    expect(decodeResponse(r)).toEqual(res);
    const bad = encodeRequest(req);
    bad[bad.length - 1] = 1;
    expect(() => decodeRequest(bad)).toThrow(/padding/);
    expect([padTo(1), padTo(1024), padTo(1025), padTo(40_000)]).toEqual([1024, 1024, 2048, 65536]);
  });

  it('decodes the indeterminate-length form other implementations send', () => {
    // GET https://a.example/v1/model with one header, as encoded by @hpke/ohttp.
    const hex = '020347455405687474707309612e6578616d706c65092f76312f6d6f64656c0d617574686f72697a6174696f6e084265617265722078000000';
    expect(decodeRequest(Buffer.from(hex, 'hex'))).toEqual({
      method: 'GET',
      scheme: 'https',
      authority: 'a.example',
      path: '/v1/model',
      headers: [['authorization', 'Bearer x']],
      body: new Uint8Array(0),
    });
  });
});

describe('interoperability with an independent OHTTP implementation (@hpke/ohttp)', () => {
  for (const [name, aead] of [
    ['AES-128-GCM', () => new Aes128Gcm()],
    ['ChaCha20-Poly1305', () => new Chacha20Poly1305()],
  ] as const) {
    it(`our client talks to their gateway (${name})`, async () => {
      const kem = new DhkemX25519HkdfSha256();
      const { privateKey, publicKey } = await kem.generateKeyPair();
      const gateway = createOhttpGateway({ keyId: 7, kem, privateKey, publicKey, kdfAeadPairs: [{ kdf: new HkdfSha256(), aead: aead() }], encoding: createStandardEncoding() });
      const seen: { method: string; url: string; auth: string | null; body: string }[] = [];
      const handler = createOhttpGatewayHandler({
        gateway,
        forward: async (r) => {
          seen.push({ method: r.method, url: r.url, auth: r.headers.get('authorization'), body: await r.text() });
          return new Response(JSON.stringify({ hello: 'phone' }), { status: 202, headers: { 'content-type': 'application/json' } });
        },
      });
      const config = await gateway.publicKeyConfig;
      const transport = createOhttpTransport({
        relayUrl: 'https://relay.example.org/ohttp',
        target: 'https://dequad.example.ac.uk',
        randomBytes: rb,
        keys: async () => decodeKeyConfigs(config),
        fetchBytes: async (url, init) => {
          const res = await handler(new Request(url, { method: init.method, headers: init.headers, body: init.body as Uint8Array<ArrayBuffer> }));
          return { status: res.status, contentType: res.headers.get('content-type'), bytes: new Uint8Array(await res.arrayBuffer()) };
        },
      });
      const r = await transport('POST', '/v1/triggers', { authorization: 'Bearer k' }, { triggers: [1] });
      expect(r).toEqual({ status: 202, body: { hello: 'phone' } });
      expect(seen).toEqual([{ method: 'POST', url: 'https://dequad.example.ac.uk/v1/triggers', auth: 'Bearer k', body: '{"triggers":[1]}' }]);
    });

    it(`their client talks to our relay and gateway (${name})`, async () => {
      const srv = aggregationServer({ flMode: 'plain' });
      const relay = relayFor(srv);
      const keys = new Uint8Array(await (await relay.app.request('/ohttp-keys')).arrayBuffer());
      vi.stubGlobal('fetch', async (url: string, init: RequestInit) => relay.app.request(new URL(url).pathname, init));
      const client = createOhttpClient({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: aead(), keyConfig: keys, encoding: createStandardEncoding(), relayUrl: 'https://relay.example.org/ohttp' });
      const res = await ohttpFetch(client, 'https://dequad.example.ac.uk/v1/model', { headers: { authorization: `Bearer ${INGEST}` } });
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ version: 1, weights: DEFAULT_MODEL.weights });
    });
  }
});

describe('OHTTP relay and gateway', () => {
  it('ten phones complete a secure round entirely through the relay; the relay sees only ciphertext of a few sizes', async () => {
    const srv = aggregationServer();
    const relay = relayFor(srv);
    const rng = mulberry32(3);
    const phones = Array.from({ length: 10 }, (_, i) => ({
      via: phoneVia(relay),
      update: clientUpdate(
        DEFAULT_MODEL,
        Array.from({ length: 8 }, () => ({ x: [1, ...Array.from({ length: MODEL_DIM - 2 }, () => Math.abs(gaussian(rng))), 1], y: (rng() < 0.3 ? 1 : 0) as 0 | 1 })),
        rng,
      )!,
      session: newSession(`p${i}`),
      done: false,
    }));
    for (let iter = 0; iter < 40 && phones.some((p) => !p.done); iter++)
      for (const p of phones) {
        if (p.done) continue;
        const r = await step(p.via.http, p.session, p.update, rb, { minClients: 3 });
        if (r.kind === 'continue') p.session = r.session;
        else {
          expect(r.kind, r.status).toBe('done');
          p.done = true;
        }
      }
    expect(phones.every((p) => p.done)).toBe(true);
    expect(srv.models.candidate()?.clients).toBe(10);

    // What the relay handled: nothing readable, only the media type forwarded, coarse sizes.
    const all = [...relay.seen.toGateway.map((x) => x.body), ...relay.seen.fromGateway];
    const asText = all.map((b) => Buffer.from(b).toString('latin1')).join('');
    for (const secret of [INGEST, '/v1/secagg', 'cPk', phones[0].session.roundId ?? 'x']) expect(asText).not.toContain(secret);
    for (const x of relay.seen.toGateway) expect(Object.keys(x.headers)).toEqual(['content-type']);
    const sizes = new Set(relay.seen.toGateway.map((x) => x.body.length));
    expect(sizes.size).toBeLessThanOrEqual(3);
  });

  it('a gateway that rotated its key makes the phone refetch it (through the relay) and retry once', async () => {
    const old = aggregationServer({ flMode: 'plain' }, 1);
    const pinnedOld = new Uint8Array(await (await old.app.request('/ohttp-keys')).arrayBuffer());
    const srv = aggregationServer({ flMode: 'plain' }, 2);
    const phone = phoneVia(relayFor(srv), pinnedOld);
    const r = await phone.transport('GET', '/v1/model', { authorization: `Bearer ${INGEST}` });
    expect(r.status).toBe(200);
    expect(phone.keyFetches()).toBe(1);
  });

  it('the gateway only reaches this server’s API, and strips headers that could carry an address', async () => {
    const srv = aggregationServer({ flMode: 'plain', trustProxy: true, rateLimitPerMinute: 1 }, 1);
    // A real address key, so the per-address limit of 1/minute bites for direct callers.
    const phone = phoneVia(relayFor(srv));
    expect((await phone.transport('GET', '/dashboard/')).status).toBe(403);
    expect((await phone.transport('GET', '/ohttp-keys')).status).toBe(403);
    const week = '2026-W49';
    const trigger = { cohortBucket: 'y1-ug-a', isoWeek: week, riskBand: 'low', topSignal: null, suggestedAction: null, epsilon: 3 };
    // Through OHTTP, a spoofed X-Forwarded-For isn't passed on, and phones aren't all lumped together as the relay.
    for (let i = 0; i < 3; i++) {
      const r = await phone.transport('POST', '/v1/triggers', { authorization: `Bearer ${INGEST}`, 'x-forwarded-for': '10.0.0.1' }, { triggers: [trigger] });
      expect(r.status).not.toBe(429);
    }
  });

  it('the relay serves one cached key config to everyone, even if the gateway goes away', async () => {
    const srv = aggregationServer({ flMode: 'plain' });
    let up = true;
    const app = createRelayApp({
      config: { ...loadRelayConfig({ RELAY_GATEWAY_URL: 'https://dequad.example.ac.uk/ohttp' }), jitterMeanMs: 0 },
      clientKey: () => 'x',
      fetch: async (u, init) => (up ? srv.app.request(new URL(u).pathname, init) : Promise.reject(new Error('down'))),
    });
    const a = new Uint8Array(await (await app.request('/ohttp-keys')).arrayBuffer());
    up = false;
    const b = new Uint8Array(await (await app.request('/ohttp-keys')).arrayBuffer());
    expect(b).toEqual(a);
    expect(decodeKeyConfigs(a)[0].keyId).toBe(1);
    expect((await app.request('/ohttp', { method: 'POST', headers: { 'content-type': 'message/ohttp-req' }, body: new Uint8Array(100) })).status).toBe(502);
    expect((await app.request('/ohttp', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'x' })).status).toBe(415);
  });

  it('keeps the relay, gateway and authority configurations apart', () => {
    expect(() => loadRelayConfig({ RELAY_GATEWAY_URL: 'https://g/ohttp', INGEST_KEYS: 'x' })).toThrow(/must not share/);
    expect(() => loadRelayConfig({ RELAY_GATEWAY_URL: 'https://g/ohttp', OHTTP_KEY: 'x' })).toThrow(/must not share/);
    expect(() => loadConfig({ INGEST_KEYS: 'i', STAFF_KEYS: 's', RELAY_GATEWAY_URL: 'https://g/ohttp' })).toThrow(/separately/);
  });
});

describe('relay timing jitter', () => {
  const ohttpPost = (app: ReturnType<typeof createRelayApp>, tag: number) =>
    app.request('/ohttp', { method: 'POST', headers: { 'content-type': 'message/ohttp-req' }, body: new Uint8Array([tag]) });
  const gatewayStub = (log: string[]) => async (_u: string, init?: RequestInit) => {
    log.push(`gateway got ${new Uint8Array(init!.body as ArrayBuffer)[0]}`);
    return new Response(new Uint8Array([1]), { headers: { 'content-type': 'message/ohttp-res' } });
  };

  it('delays are exponential with the configured mean, capped, and off at 0', () => {
    const samples = Array.from({ length: 20_000 }, () => jitterDelay(1000, 5000, Math.random()));
    const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
    // The cap trims the mean to 1000·(1 − e^−5) ≈ 993 ms.
    expect(mean).toBeGreaterThan(993 * 0.96);
    expect(mean).toBeLessThan(993 * 1.04);
    expect(Math.max(...samples)).toBeLessThanOrEqual(5000);
    expect(jitterDelay(0, 5000, 0.9)).toBe(0);
    expect(loadRelayConfig({ RELAY_GATEWAY_URL: 'https://g/ohttp' })).toMatchObject({ jitterMeanMs: 1000, jitterMaxMs: 5000 });
  });

  it('holds each request before forwarding it and each reply before returning it', async () => {
    const log: string[] = [];
    const app = createRelayApp({
      config: loadRelayConfig({ RELAY_GATEWAY_URL: 'https://g/ohttp' }),
      clientKey: () => 'x',
      fetch: gatewayStub(log),
      uniform: () => 0.5,
      sleep: async (ms) => void log.push(`wait ${Math.round(ms)}`),
    });
    expect((await ohttpPost(app, 7)).status).toBe(200);
    // ln 2 × 1000 ms ≈ 693 ms each way.
    expect(log).toEqual(['wait 693', 'gateway got 7', 'wait 693']);
  });

  it('requests that arrive close together can leave in a different order', async () => {
    const log: string[] = [];
    const draws = [0.99, 0.01, 0.01, 0.01];
    const app = createRelayApp({
      config: { ...loadRelayConfig({ RELAY_GATEWAY_URL: 'https://g/ohttp' }), jitterMeanMs: 20, jitterMaxMs: 200 },
      clientKey: () => 'x',
      fetch: gatewayStub(log),
      uniform: () => draws.shift() ?? 0.5,
    });
    await Promise.all([ohttpPost(app, 1), ohttpPost(app, 2)]);
    expect(log).toEqual(['gateway got 2', 'gateway got 1']);
  });

  it('refuses new requests when too many are being held', async () => {
    const release: (() => void)[] = [];
    const app = createRelayApp({
      config: { ...loadRelayConfig({ RELAY_GATEWAY_URL: 'https://g/ohttp' }), maxPending: 2 },
      clientKey: () => 'x',
      fetch: gatewayStub([]),
      sleep: () => new Promise<void>((r) => release.push(r)),
    });
    const held = [ohttpPost(app, 1), ohttpPost(app, 2)];
    await new Promise((r) => setTimeout(r, 10));
    expect((await ohttpPost(app, 3)).status).toBe(503);
    // Let the held ones through (two waits each).
    for (let i = 0; i < 20 && release.length; i++) {
      release.splice(0).forEach((r) => r());
      await new Promise((r) => setTimeout(r, 5));
    }
    expect((await Promise.all(held)).map((r) => r.status)).toEqual([200, 200]);
  });
});
