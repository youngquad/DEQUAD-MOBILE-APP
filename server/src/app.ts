import { randomBytes, createHash } from 'node:crypto';
import { Hono, type Context } from 'hono';
import { bearerAuth } from 'hono/bearer-auth';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import { addDays, isoWeek } from '../../src/core/time';
import type { NudgeTrigger } from '../../src/core/types';
import { summarise } from './aggregate';
import type { Config } from './config';
import type { TriggerStore } from './db';
import { validateTrigger } from './validate';

export const MAX_BATCH = 10;

export interface AppDeps {
  config: Config;
  store: TriggerStore;
  now?: () => Date;
  /** How to identify a client for rate limiting. Never stored or logged. */
  clientKey?: (c: Context) => string;
}

/**
 * Fixed-window rate limiter held only in memory. Client keys are hashed with
 * a random per-process salt so even a memory dump can't be matched to IPs.
 */
function rateLimiter(perMinute: number) {
  const salt = randomBytes(16);
  let window = 0;
  let hits = new Map<string, number>();
  return (client: string, nowMs: number): boolean => {
    const w = Math.floor(nowMs / 60_000);
    if (w !== window) {
      window = w;
      hits = new Map();
    }
    const id = createHash('sha256').update(salt).update(client).digest('base64');
    const n = (hits.get(id) ?? 0) + 1;
    hits.set(id, n);
    return n <= perMinute;
  };
}

const socketAddress = (c: Context) =>
  // @hono/node-server exposes the Node request as env.incoming
  (c.env as { incoming?: { socket?: { remoteAddress?: string } } })?.incoming?.socket?.remoteAddress ?? 'unknown';

export function createApp({ config, store, now = () => new Date(), clientKey }: AppDeps) {
  const keyOf =
    clientKey ??
    ((c: Context) =>
      (config.trustProxy && c.req.header('x-forwarded-for')?.split(',')[0]?.trim()) || socketAddress(c));
  const app = new Hono();
  const allow = rateLimiter(config.rateLimitPerMinute);

  app.use(secureHeaders());
  if (config.corsOrigins.length) {
    app.use(cors({ origin: config.corsOrigins, allowMethods: ['GET', 'POST'], allowHeaders: ['authorization', 'content-type'] }));
  }
  // Deliberately no request logger: access logs would record IPs and timings next to reports.

  app.get('/healthz', (c) => c.json({ ok: true }));

  // ---- Ingestion (mobile app) ----------------------------------------------
  app.post(
    '/v1/triggers',
    bodyLimit({ maxSize: 8 * 1024, onError: (c) => c.json({ error: 'payload too large' }, 413) }),
    bearerAuth({ token: config.ingestKeys }),
    async (c) => {
      if (!allow(keyOf(c), now().getTime())) return c.json({ error: 'rate limited' }, 429);

      let body: unknown;
      try {
        body = await c.req.json();
      } catch {
        return c.json({ error: 'invalid JSON' }, 400);
      }
      const items = (body as { triggers?: unknown })?.triggers;
      if (!Array.isArray(items) || items.length === 0 || items.length > MAX_BATCH) {
        return c.json({ error: `body must be { "triggers": [...] } with 1–${MAX_BATCH} items` }, 400);
      }

      const at = now();
      const valid: NudgeTrigger[] = [];
      for (let i = 0; i < items.length; i++) {
        const r = validateTrigger(items[i], config, at);
        // All-or-nothing, so the client knows exactly what to retry or drop.
        if (!r.ok) return c.json({ error: `triggers[${i}]: ${r.error}` }, 422);
        valid.push(r.trigger);
      }
      store.insertMany(valid);
      return c.json({ accepted: valid.length }, 202);
    },
  );

  // ---- Aggregates (support teams) ------------------------------------------
  const staff = bearerAuth({ token: config.staffKeys });

  app.get('/v1/cohorts/:cohort/weeks/:week/summary', staff, (c) => {
    const { cohort, week } = c.req.param();
    if (!/^\d{4}-W\d{2}$/.test(week)) return c.json({ error: 'invalid week' }, 400);
    const summary = summarise(store.forCohortWeek(cohort, week), cohort, week, config.minReports);
    return c.json(summary);
  });

  app.get('/v1/cohorts/:cohort/trend', staff, (c) => {
    const { cohort } = c.req.param();
    const weeks = Math.min(26, Math.max(1, Number(c.req.query('weeks') ?? 8)));
    // Walk back from the last complete week so missing weeks show up as unpublished, not silently skipped.
    const end = now();
    const labels = Array.from({ length: weeks }, (_, i) => isoWeek(addDays(end, -7 * (weeks - i))));
    return c.json({
      cohortBucket: cohort,
      weeks: labels.map((w) => {
        const s = summarise(store.forCohortWeek(cohort, w), cohort, w, config.minReports);
        return s.published
          ? {
              isoWeek: w,
              published: true,
              reports: s.reports,
              elevatedShare: s.riskBand.elevated.share,
              elevatedCi95: s.riskBand.elevated.ci95,
              emergingShare: s.riskBand.emerging.share,
              emergingCi95: s.riskBand.emerging.ci95,
            }
          : { isoWeek: w, published: false };
      }),
    });
  });

  app.notFound((c) => c.json({ error: 'not found' }, 404));
  app.onError((err, c) => {
    if ('getResponse' in err && typeof err.getResponse === 'function') return err.getResponse() as Response;
    console.error('internal error:', err.message); // message only: never log request bodies
    return c.json({ error: 'internal error' }, 500);
  });

  return app;
}
