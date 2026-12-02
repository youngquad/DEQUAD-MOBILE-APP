/**
 * Oblivious HTTP relay (RFC 9458).
 *
 * Run this for (or better, by) a party other than the university running the
 * aggregation server: for example a students' union, or a commercial OHTTP
 * relay. It forwards encrypted requests from phones to the gateway and
 * encrypted replies back. It sees phones' addresses but can't read anything;
 * the gateway can read requests but sees only the relay's address. Privacy
 * holds as long as the two operators don't collude.
 *
 * Deliberately: no logs, no cookies, nothing forwarded but the media type, a
 * per-client rate limit held only in memory with salted hashes, and one
 * cached copy of the gateway's key served to every client (so the gateway
 * can't hand out per-phone keys to tell phones apart).
 *
 * TIMING JITTER. Without it, someone who can watch traffic on both sides of
 * the relay matches requests by time: a phone's request goes in at t, the
 * gateway receives one at t + a few ms. So the relay holds each request for a
 * random time before forwarding it, and each reply for another random time
 * before returning it. Delays are exponentially distributed (memoryless, as in
 * Poisson mix networks): having waited a while says nothing about how much
 * longer a request will wait, so requests that arrive close together leave in
 * an unpredictable order. Capped so no request waits too long. The protection
 * grows with traffic: a delay only hides a request among others that pass
 * through the relay in the same window.
 */
import { randomBytes } from "node:crypto";
import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import {
  KEYS_MEDIA_TYPE,
  REQUEST_MEDIA_TYPE,
  RESPONSE_MEDIA_TYPE,
} from "../../src/core/ohttp/ohttp";
import { rateLimiter, socketAddress } from "./app";

export interface RelayConfig {
  port: number;
  /** The gateway's OHTTP endpoint, e.g. https://dequad.example.ac.uk/ohttp. */
  gatewayUrl: string;
  /** Where the gateway publishes its key config; defaults to /ohttp-keys next to gatewayUrl. */
  gatewayKeysUrl: string;
  rateLimitPerMinute: number;
  trustProxy: boolean;
  corsOrigins: string[];
  keysTtlSeconds: number;
  /** Mean of the random delay added in EACH direction (ms). 0 turns jitter off. */
  jitterMeanMs: number;
  /** No single delay exceeds this (ms). */
  jitterMaxMs: number;
  /** Requests held at once; more are refused (503) so held requests can't exhaust memory. */
  maxPending: number;
}

/** Exponentially distributed delay with the given mean, capped. `u` is uniform in [0, 1). */
export function jitterDelay(meanMs: number, maxMs: number, u: number): number {
  if (meanMs <= 0) return 0;
  return Math.min(maxMs, -meanMs * Math.log(1 - u));
}

/** Uniform in [0, 1) from the OS CSPRNG (48 bits): Math.random would let delays be predicted. */
const secureUniform = () => randomBytes(6).readUIntBE(0, 6) / 2 ** 48;

const list = (v: string | undefined) =>
  (v ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

export function loadRelayConfig(
  env: NodeJS.ProcessEnv = process.env,
): RelayConfig {
  if (
    env.INGEST_KEYS ||
    env.STAFF_KEYS ||
    env.ADMIN_KEYS ||
    env.OHTTP_KEY ||
    env.AUTHORITY_SECRET_KEY
  )
    throw new Error(
      "The relay must not share configuration with the aggregation server or the enrolment authority.",
    );
  const gatewayUrl = env.RELAY_GATEWAY_URL?.trim();
  if (!gatewayUrl)
    throw new Error(
      "RELAY_GATEWAY_URL must be set (the gateway’s /ohttp endpoint).",
    );
  const u = new URL(gatewayUrl);
  return {
    port: Number(env.RELAY_PORT ?? 8789),
    gatewayUrl,
    gatewayKeysUrl:
      env.RELAY_GATEWAY_KEYS_URL?.trim() ||
      new URL("/ohttp-keys", u).toString(),
    rateLimitPerMinute: Number(env.RELAY_RATE_LIMIT_PER_MINUTE ?? 120),
    trustProxy: env.TRUST_PROXY === "true",
    corsOrigins: list(env.CORS_ORIGINS),
    keysTtlSeconds: Number(env.RELAY_KEYS_TTL_SECONDS ?? 3600),
    jitterMeanMs: Number(env.RELAY_JITTER_MEAN_MS ?? 1000),
    jitterMaxMs: Number(env.RELAY_JITTER_MAX_MS ?? 5000),
    maxPending: Number(env.RELAY_MAX_PENDING ?? 1000),
  };
}

export function createRelayApp(deps: {
  config: RelayConfig;
  /** Fetch used to reach the gateway (injectable for tests). */
  fetch?: (input: string, init?: RequestInit) => Promise<Response>;
  now?: () => Date;
  clientKey?: (c: Context) => string;
  /** Injectable for tests. */
  sleep?: (ms: number) => Promise<void>;
  uniform?: () => number;
}) {
  const { config } = deps;
  const upstream =
    deps.fetch ?? ((i: string, init?: RequestInit) => fetch(i, init));
  const now = deps.now ?? (() => new Date());
  const keyOf =
    deps.clientKey ??
    ((c: Context) =>
      (config.trustProxy &&
        c.req.header("x-forwarded-for")?.split(",")[0]?.trim()) ||
      socketAddress(c));
  const allow = rateLimiter(config.rateLimitPerMinute);
  let keys: { bytes: Uint8Array; until: number } | null = null;
  const sleep =
    deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const uniform = deps.uniform ?? secureUniform;
  const hold = () =>
    sleep(jitterDelay(config.jitterMeanMs, config.jitterMaxMs, uniform()));
  let pending = 0;

  const app = new Hono();
  app.use(secureHeaders());
  if (config.corsOrigins.length)
    app.use(
      cors({
        origin: config.corsOrigins,
        allowMethods: ["GET", "POST"],
        allowHeaders: ["content-type"],
      }),
    );
  // Deliberately no request logger.

  app.get("/healthz", (c) => c.json({ ok: true }));

  app.get("/ohttp-keys", async (c) => {
    const t = now().getTime();
    if (!keys || keys.until < t) {
      try {
        const res = await upstream(config.gatewayKeysUrl, {
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) throw new Error();
        keys = {
          bytes: new Uint8Array(await res.arrayBuffer()),
          until: t + config.keysTtlSeconds * 1000,
        };
      } catch {
        if (!keys) return c.json({ error: "gateway unavailable" }, 502);
        // Keep serving the copy we have rather than fail.
      }
    }
    return new Response(keys.bytes as Uint8Array<ArrayBuffer>, {
      headers: {
        "content-type": KEYS_MEDIA_TYPE,
        "cache-control": `public, max-age=${config.keysTtlSeconds}`,
      },
    });
  });

  app.post(
    "/ohttp",
    bodyLimit({
      maxSize: 64 * 1024,
      onError: (c) => c.json({ error: "payload too large" }, 413),
    }),
    async (c) => {
      if (!allow(keyOf(c), now().getTime()))
        return c.json({ error: "rate limited" }, 429);
      if (c.req.header("content-type") !== REQUEST_MEDIA_TYPE)
        return c.json(
          { error: `content-type must be ${REQUEST_MEDIA_TYPE}` },
          415,
        );
      if (pending >= config.maxPending)
        return c.json({ error: "relay busy" }, 503);
      pending++;
      try {
        return await forward(c);
      } finally {
        pending--;
      }
    },
  );

  async function forward(c: Context): Promise<Response> {
    const body = new Uint8Array(await c.req.arrayBuffer());
    await hold(); // decorrelate when the request arrived from when the gateway sees it
    let res: Response;
    try {
      // Only the media type: no client address, cookies, user agent or anything else.
      res = await upstream(config.gatewayUrl, {
        method: "POST",
        headers: { "content-type": REQUEST_MEDIA_TYPE },
        body: body as Uint8Array<ArrayBuffer>,
        signal: AbortSignal.timeout(20_000),
      });
    } catch {
      return c.json({ error: "gateway unavailable" }, 502);
    }
    const ct = res.headers.get("content-type") ?? "";
    const reply = await res.arrayBuffer();
    await hold(); // and when the gateway answered from when the phone gets the answer
    // Pass on encrypted replies and the gateway's key-problem reports; nothing else from the gateway.
    if (res.status === 200 && ct === RESPONSE_MEDIA_TYPE)
      return new Response(reply, {
        status: 200,
        headers: {
          "content-type": RESPONSE_MEDIA_TYPE,
          "cache-control": "no-store",
        },
      });
    if (ct.startsWith("application/problem+json"))
      return new Response(reply, {
        status: res.status,
        headers: { "content-type": "application/problem+json" },
      });
    return c.json({ error: "gateway error" }, res.status === 429 ? 503 : 502);
  }

  app.notFound((c) => c.json({ error: "not found" }, 404));
  return app;
}
