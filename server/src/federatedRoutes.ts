import type { Hono, MiddlewareHandler } from 'hono';
import { bearerAuth } from 'hono/bearer-auth';
import { bodyLimit } from 'hono/body-limit';
import type { Config } from './config';
import { maybeRunRound, privacySummary, validateUpdate } from './federated';
import type { ModelRecord, ModelStore } from './modelStore';
import type { SecAggCoordinator } from './secagg';
import type { TransparencyLog } from './translog';
import { modelEntry } from '../../src/core/transparency/log';

export const MAX_UPDATE_BATCH = 5;

const publicModel = (m: ModelRecord) => ({ version: m.version, weights: m.weights });

export function mountFederated(
  app: Hono,
  opts: { config: Config; models: ModelStore; secagg: SecAggCoordinator; rateLimit: MiddlewareHandler; log?: TransparencyLog | null },
) {
  const { config, models } = opts;
  const anyKey = bearerAuth({ token: [...config.ingestKeys, ...config.staffKeys, ...config.adminKeys] });
  const ingest = bearerAuth({ token: config.ingestKeys });
  const readers = bearerAuth({ token: [...config.staffKeys, ...config.adminKeys] });
  const admin: MiddlewareHandler = config.adminKeys.length
    ? bearerAuth({ token: config.adminKeys })
    : async (c) => c.json({ error: 'model promotion is disabled: no ADMIN_KEYS configured' }, 403);

  // ---- Apps: fetch the active model -----------------------------------------
  app.get('/v1/model', anyKey, (c) => {
    c.header('cache-control', 'no-store');
    const cand = models.candidate();
    const active = models.active();
    const audit = cand && opts.secagg.auditWanted(cand.version) ? cand : null;
    return c.json({
      ...publicModel(active),
      // Proof that this exact model is in the public log, cosigned by witnesses.
      ...(opts.log ? { log: opts.log.proof(modelEntry(active, 'active')) } : {}),
      dp: { clipNorm: config.flClipNorm, noiseMultiplier: config.flNoiseMultiplier },
      aggregation: config.flMode,
      // While a candidate is being audited, phones score it privately on their own data.
      ...(audit ? { audit: publicModel(audit), ...(opts.log ? { auditLog: opts.log.proof(modelEntry(audit, 'candidate')) } : {}) } : {}),
    });
  });

  // ---- Apps: submit noised updates -----------------------------------------
  app.post(
    '/v1/model-updates',
    bodyLimit({ maxSize: 8 * 1024, onError: (c) => c.json({ error: 'payload too large' }, 413) }),
    ingest,
    opts.rateLimit,
    async (c) => {
      if (config.flMode === 'secure')
        return c.json({ error: 'this server only accepts updates through secure aggregation (/v1/secagg)' }, 410);
      let body: unknown;
      try {
        body = await c.req.json();
      } catch {
        return c.json({ error: 'invalid JSON' }, 400);
      }
      const items = (body as { updates?: unknown })?.updates;
      if (!Array.isArray(items) || items.length === 0 || items.length > MAX_UPDATE_BATCH) {
        return c.json({ error: `body must be { "updates": [...] } with 1–${MAX_UPDATE_BATCH} items` }, 400);
      }
      const active = models.active();
      if (models.pendingCount(active.version) + items.length > config.flMaxPending) {
        return c.json({ error: 'not accepting updates for this model version right now' }, 503);
      }
      const valid: { delta: number[]; exampleBucket: number }[] = [];
      for (let i = 0; i < items.length; i++) {
        const r = validateUpdate(items[i], config, active.version);
        if (!r.ok) return c.json({ error: `updates[${i}]: ${r.error}`, activeVersion: active.version }, r.status);
        valid.push({ delta: r.delta, exampleBucket: r.exampleBucket });
      }
      models.addUpdates(active.version, valid);
      maybeRunRound(models, config);
      return c.json({ accepted: valid.length }, 202);
    },
  );

  // ---- Staff: model status --------------------------------------------------
  app.get('/v1/model/status', readers, (c) => {
    const active = models.active();
    const candidate = models.candidate();
    return c.json({
      active,
      candidate,
      pendingUpdates: models.pendingCount(active.version),
      roundSize: config.roundSize,
      promotionEnabled: config.adminKeys.length > 0,
      history: models.history(20),
      privacy: privacySummary(config),
      aggregation: opts.secagg.status(),
      transparency: opts.log ? opts.log.status() : null,
      fairness: candidate
        ? { report: opts.secagg.fairnessReport(candidate.version), auditing: opts.secagg.auditWanted(candidate.version) }
        : null,
    });
  });

  // ---- Admin: decide on a candidate ----------------------------------------
  const decide = (action: 'promote' | 'reject') =>
    app.post(`/v1/model/candidates/:version/${action}`, admin, async (c) => {
      const version = Number(c.req.param('version'));
      const cand = models.candidate();
      if (!cand || cand.version !== version) return c.json({ error: 'no such candidate' }, 404);
      if (action === 'promote') {
        // A candidate that failed its fairness audit needs an explicit acknowledgement to go live.
        const report = opts.secagg.fairnessReport(version);
        if (report && !report.passed && c.req.query('acknowledge') !== 'fairness')
          return c.json({ error: 'this candidate failed its fairness audit; add ?acknowledge=fairness to promote it anyway', fairness: report }, 409);
        models.promote(version);
      } else {
        models.setStatus(version, 'rejected', 'Rejected by admin');
        // Updates collected while this candidate waited still target the active model, so the next round can use them.
        if (config.flMode === 'plain') maybeRunRound(models, config);
      }
      return c.json({ ok: true, active: publicModel(models.active()) });
    });
  decide('promote');
  decide('reject');
}
