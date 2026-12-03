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
import { mountDashboard } from './dashboard';
import { mountFederated } from './federatedRoutes';
import type { ModelStore } from './modelStore';
import { openSecAgg, type SecAggCoordinator } from './secagg';
import { mountSecAgg } from './secaggRoutes';
import { keyConfigHex, mountGateway } from './gateway';
import { mountTransparencyLog, openTransparencyLog, type TransparencyLog } from './translog';
import { modelEntry } from '../../src/core/transparency/log';

export const MAX_BATCH = 10;

/** Monday (UTC) of an ISO week label like "2026-W48". */
export function isoWeekMonday(label: string): Date {
  const [y, w] = label.split('-W').map(Number);
  const jan4 = new Date(Date.UTC(y, 0, 4));
  const monday1 = addDays(jan4, -((jan4.getUTCDay() + 6) % 7));
  return addDays(monday1, (w - 1) * 7);
}

/** The week itself and the (n−1) weeks before it. */
export function windowWeeks(label: string, n: number): string[] {
  const monday = isoWeekMonday(label);
  return Array.from({ length: n }, (_, k) => isoWeek(addDays(monday, -7 * k)));
}

/** ?window=1 (single week, default) or ?window=4 (rolling 4 weeks pooled). */
const windowParam = (v: string | undefined) => (v === '4' ? 4 : 1);

export interface AppDeps {
  config: Config;
  store: TriggerStore;
  models: ModelStore;
  /** Secure aggregation coordinator. Defaults to an in-memory one (fine for tests; pass a persistent one in production). */
  secagg?: SecAggCoordinator;
  /** Transparency log. Defaults to an in-memory one when LOG_KEY is set (pass a persistent one in production). */
  log?: TransparencyLog;
  now?: () => Date;
  /** How to identify a client for rate limiting. Never stored or logged. */
  clientKey?: (c: Context) => string;
}

/**
 * Fixed-window rate limiter held only in memory. Client keys are hashed with
 * a random per-process salt so even a memory dump can't be matched to IPs.
 */
export function rateLimiter(perMinute: number) {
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

export const socketAddress = (c: Context) =>
  // @hono/node-server exposes the Node request as env.incoming
  (c.env as { incoming?: { socket?: { remoteAddress?: string } } })?.incoming?.socket?.remoteAddress ?? 'unknown';

export function createApp({ config, store, models, secagg: secaggIn, log: logIn, now = () => new Date(), clientKey }: AppDeps) {
  const secagg = secaggIn ?? openSecAgg(':memory:', { config, models, now });
  const log = config.logKey
    ? (logIn ?? openTransparencyLog(':memory:', { secretKey: config.logKey, witnesses: config.logWitnessKeys, now }))
    : null;
  /** Put what phones may be asked to trust into the log. Idempotent; run before anything is served from it. */
  const syncLog = () => {
    if (!log) return;
    log.append(modelEntry(models.active(), 'active'));
    const cand = models.candidate();
    if (cand) log.append(modelEntry(cand, 'candidate'));
    if (config.ohttpKey) log.append({ type: 'ohttp-key', keyConfig: keyConfigHex(config.ohttpKey) });
  };
  syncLog();
  const outerKeyOf =
    clientKey ??
    ((c: Context) =>
      (config.trustProxy && c.req.header('x-forwarded-for')?.split(',')[0]?.trim()) || socketAddress(c));
  // Requests that arrived through OHTTP carry no address: every one counts as a different client here,
  // and the relay (which does see addresses) is responsible for per-client limits.
  let ohttpSeq = 0;
  const keyOf = (c: Context) => ((c.env as { ohttp?: boolean } | undefined)?.ohttp ? `ohttp:${++ohttpSeq}` : outerKeyOf(c));
  const app = new Hono();
  const allow = rateLimiter(config.rateLimitPerMinute);
  const allowUpdates = rateLimiter(config.rateLimitPerMinute);
  // Secure aggregation needs a few polls per phase, so it gets its own, larger budget.
  const allowSecAgg = rateLimiter(config.rateLimitPerMinute * 4);

  app.use(secureHeaders());
  if (config.corsOrigins.length) {
    app.use(cors({ origin: config.corsOrigins, allowMethods: ['GET', 'POST'], allowHeaders: ['authorization', 'content-type', 'x-round-token'] }));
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
  const staff = bearerAuth({ token: [...config.staffKeys, ...config.adminKeys] });

  // Only cohorts that have ever met the reporting threshold are listed, so the
  // list itself can't reveal that a tiny cohort exists.
  app.get('/v1/cohorts', staff, (c) =>
    c.json({ cohorts: store.publishableCohorts(config.minReports), minReports: config.minReports }),
  );

  app.get('/v1/cohorts/:cohort/weeks/:week/summary', staff, (c) => {
    const { cohort, week } = c.req.param();
    if (!/^\d{4}-W\d{2}$/.test(week)) return c.json({ error: 'invalid week' }, 400);
    const win = windowParam(c.req.query('window'));
    // Pooling weeks costs no extra privacy: each report was randomised once, on the device, when it was sent.
    const pooled = windowWeeks(week, win).flatMap((w) => store.forCohortWeek(cohort, w));
    return c.json({ ...summarise(pooled, cohort, week, config.minReports), windowWeeks: win });
  });

  app.get('/v1/cohorts/:cohort/trend', staff, (c) => {
    const { cohort } = c.req.param();
    const weeks = Math.min(26, Math.max(1, Number(c.req.query('weeks') ?? 8)));
    // Walk back from the last complete week so missing weeks show up as unpublished, not silently skipped.
    const end = now();
    const labels = Array.from({ length: weeks }, (_, i) => isoWeek(addDays(end, -7 * (weeks - i))));
    const win = windowParam(c.req.query('window'));
    return c.json({
      cohortBucket: cohort,
      windowWeeks: win,
      weeks: labels.map((w) => {
        const pooled = windowWeeks(w, win).flatMap((x) => store.forCohortWeek(cohort, x));
        const s = summarise(pooled, cohort, w, config.minReports);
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
          : { isoWeek: w, published: false, reason: s.reason };
      }),
    });
  });

  if (log) {
    // Candidates appear when a round ends; catch them on the requests phones and witnesses make anyway.
    for (const p of ['/v1/model', '/v1/secagg/round', '/v1/log/*'])
      app.use(p, async (_c, next) => {
        syncLog();
        await next();
      });
    mountTransparencyLog(app, log, async (c, next) => {
      if (!allow(`log:${keyOf(c)}`, now().getTime())) return c.json({ error: 'rate limited' }, 429);
      await next();
    });
    if (config.ohttpKey) {
      const entry = { type: 'ohttp-key' as const, keyConfig: keyConfigHex(config.ohttpKey) };
      // Phones that fetched the gateway key through the relay check it against the log before using it.
      app.get('/v1/log/ohttp-key', (c) => c.json({ keyConfig: entry.keyConfig, log: log.proof(entry) }));
    }
  }

  mountSecAgg(app, {
    config,
    secagg,
    log,
    // Inside a round, limit per participant token rather than per IP: many students share one campus NAT address.
    rateLimit: async (c, next) => {
      const token = c.req.header('x-round-token');
      if (!allowSecAgg(token ? `round-token:${token}` : keyOf(c), now().getTime()))
        return c.json({ error: 'rate limited' }, 429);
      await next();
    },
  });
  mountFederated(app, {
    config,
    models,
    secagg,
    log,
    rateLimit: async (c, next) => {
      if (!allowUpdates(keyOf(c), now().getTime())) return c.json({ error: 'rate limited' }, 429);
      await next();
    },
  });
  mountDashboard(app);
  if (config.ohttpKey) mountGateway(app, { key: config.ohttpKey, rateLimitPerMinute: config.ohttpRateLimitPerMinute, keyOf: outerKeyOf, now });

  app.notFound((c) => c.json({ error: 'not found' }, 404));
  app.onError((err, c) => {
    if ('getResponse' in err && typeof err.getResponse === 'function') return err.getResponse() as Response;
    console.error('internal error:', err.message); // message only: never log request bodies
    return c.json({ error: 'internal error' }, 500);
  });

  return app;
}
