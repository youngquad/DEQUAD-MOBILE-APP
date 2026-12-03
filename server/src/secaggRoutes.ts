import type { Context, Hono, MiddlewareHandler } from 'hono';
import { bearerAuth } from 'hono/bearer-auth';
import { bodyLimit } from 'hono/body-limit';
import type { Config } from './config';
import type { Reply, SecAggCoordinator } from './secagg';
import type { TransparencyLog } from './translog';
import type { LogEntry } from '../../src/core/transparency/log';

/**
 * Participant endpoints for secure aggregation. All need the ingest key; each
 * device then identifies itself within a round by the random token it got
 * when it joined (header `x-round-token`), never by a device ID.
 */
export function mountSecAgg(
  app: Hono,
  opts: { config: Config; secagg: SecAggCoordinator; rateLimit: MiddlewareHandler; log?: TransparencyLog | null },
) {
  const slotEntry = (k: { epoch: string; slot: number; pk: string; sig: string }): LogEntry => ({
    type: 'slot-key',
    epoch: k.epoch,
    slot: k.slot,
    pk: k.pk,
    sig: k.sig,
  });
  const { secagg } = opts;
  const ingest = bearerAuth({ token: opts.config.ingestKeys });
  const base = '/v1/secagg';
  // 255 devices × one 188-char ciphertext each, plus JSON overhead.
  const limit = (kb: number) => bodyLimit({ maxSize: kb * 1024, onError: (c) => c.json({ error: 'payload too large' }, 413) });

  const send = (c: Context, r: Reply) => {
    c.header('cache-control', 'no-store');
    return c.json(r.body, r.status);
  };
  const token = (c: Context) => c.req.header('x-round-token') ?? '';
  const json = async (c: Context) => {
    try {
      return await c.req.json();
    } catch {
      return undefined;
    }
  };

  app.use(`${base}/*`, ingest, opts.rateLimit);
  app.get(`${base}/round`, (c) => send(c, secagg.current()));
  app.post(`${base}/rounds/:id/advertise`, limit(2), async (c) => {
    const body = await json(c);
    const r = secagg.advertise(c.req.param('id'), body);
    // A signed round's slot key goes into the public log as soon as the coordinator has accepted it, so
    // witnesses can cosign it before phones need the proof (when the roster is handed out).
    if (r.status === 201 && opts.log && body?.epochKey) opts.log.append(slotEntry(body.epochKey));
    return send(c, r);
  });
  app.get(`${base}/rounds/:id/roster`, (c) => {
    const r = secagg.roster(c.req.param('id'), token(c));
    const key = r.body.epochKey as Parameters<typeof slotEntry>[0] | undefined;
    if (r.status === 200 && opts.log && key) r.body.epochKeyLog = opts.log.proof(slotEntry(key));
    return send(c, r);
  });
  app.post(`${base}/rounds/:id/shares`, limit(64), async (c) =>
    send(c, secagg.submitShares(c.req.param('id'), token(c), await json(c))),
  );
  app.get(`${base}/rounds/:id/inbox`, (c) => send(c, secagg.inbox(c.req.param('id'), token(c))));
  app.post(`${base}/rounds/:id/masked`, limit(1), async (c) =>
    send(c, secagg.submitMasked(c.req.param('id'), token(c), await json(c))),
  );
  app.get(`${base}/rounds/:id/survivors`, (c) => send(c, secagg.survivors(c.req.param('id'), token(c))));
  app.post(`${base}/rounds/:id/consistency`, limit(1), async (c) =>
    send(c, secagg.submitConsistency(c.req.param('id'), token(c), await json(c))),
  );
  app.get(`${base}/rounds/:id/consistency`, (c) => send(c, secagg.consistencyProof(c.req.param('id'), token(c))));
  app.post(`${base}/rounds/:id/unmask`, limit(32), async (c) =>
    send(c, secagg.submitUnmask(c.req.param('id'), token(c), await json(c))),
  );
}
