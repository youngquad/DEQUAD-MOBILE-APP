/**
 * Secure aggregation coordinator (FL_MODE=secure).
 *
 * Runs the four-phase protocol in src/core/secagg between phones that are
 * online at the same time. The server relays encrypted shares it cannot read,
 * and at the end learns only the SUM of the participants' noised updates,
 * which becomes a candidate model for admin review as in plain mode.
 *
 * Phase deadlines are checked lazily on every request (no background timers),
 * so the coordinator works the same under tests, one process, or a restart.
 *
 * Stored per round, and deleted when the round ends: public keys, encrypted
 * shares, masked inputs and unmask responses, plus a random per-round token
 * hash used to tell participants apart. No device ID, IP or account.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { AUDIT_DIM, AUDIT_SCALE, AUDIT_SENSITIVITY, auditReport, honestContributors, type AuditReport } from '../../src/core/audit';
import { applyMeanUpdate } from '../../src/core/federated';
import { MODEL_DIM } from '../../src/core/risk';
import { CLAMP, decode } from '../../src/core/secagg/encoding';
import { verifyAdvert, verifyConsistency } from '../../src/core/secagg/identity';
import { epochOf, TOKEN_SLOTS, verifyEpochKey, verifyToken, type EpochKeyStatement } from '../../src/core/secagg/tokens';
import {
  plainThreshold,
  signedThreshold,
  unmaskSum,
  type RosterEntry,
  type UnmaskMessage,
} from '../../src/core/secagg/protocol';
import type { Config } from './config';
import { recordRoundResult } from './federated';
import type { ModelStore } from './modelStore';

export type Phase = 'advertise' | 'share' | 'masked' | 'consistency' | 'unmask' | 'done' | 'failed';
const OPEN_PHASES: Phase[] = ['advertise', 'share', 'masked', 'consistency', 'unmask'];
const ORDER: Phase[] = ['advertise', 'share', 'masked', 'consistency', 'unmask', 'done'];

/** nonce (12) + plaintext (from, to, s share 32, b share 32) + tag (16), hex. */
export const SHARE_CT_HEX_LENGTH = 2 * (12 + 2 + 64 + 16);
const HEX32 = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{128}$/;

export interface Reply {
  status: 200 | 201 | 400 | 404 | 409 | 410 | 422 | 425;
  body: Record<string, unknown>;
}
const ok = (body: Record<string, unknown>, status: 200 | 201 = 200): Reply => ({ status, body });
const err = (status: Reply['status'], error: string, extra: Record<string, unknown> = {}): Reply => ({
  status,
  body: { error, ...extra },
});

interface RoundRow {
  id: string;
  model_version: number;
  /** 'update' trains the model; 'audit' measures a candidate's fairness. */
  purpose: 'update' | 'audit';
  dim: number | null;
  /** Audit rounds: the candidate being audited, and the target noise σ of the released sum. */
  target_version: number | null;
  sigma: number | null;
  phase: Phase;
  signed: number;
  /** Signed rounds: the (day, slot) whose anonymous credentials this round accepts, and that slot's key. */
  epoch: string | null;
  slot: number | null;
  epoch_key: string | null;
  threshold: number | null;
  deadline: number;
  note: string | null;
  result_version: number | null;
  u1: number | null;
  u2: number | null;
  u3: number | null;
  responders: number | null;
}
interface ClientRow {
  idx: number;
  c_pk: string;
  s_pk: string;
  /** Signed rounds: the advert as sent (credential + signature), relayed to peers so they can verify it. */
  advert: string | null;
  /** Signed rounds: the credential's throwaway key. Unique to this round; says nothing about the phone. */
  device_pk: string | null;
  consistency_sig: string | null;
  shared: number;
  masked: string | null;
  unmask: string | null;
}

export interface SecAggCoordinator {
  /** The round apps should join, opening one if none is running and no candidate awaits review. */
  current(): Reply;
  advertise(roundId: string, body: unknown): Reply;
  roster(roundId: string, token: string): Reply;
  submitShares(roundId: string, token: string, body: unknown): Reply;
  inbox(roundId: string, token: string): Reply;
  submitMasked(roundId: string, token: string, body: unknown): Reply;
  survivors(roundId: string, token: string): Reply;
  submitConsistency(roundId: string, token: string, body: unknown): Reply;
  consistencyProof(roundId: string, token: string): Reply;
  submitUnmask(roundId: string, token: string, body: unknown): Reply;
  status(): { recent: Record<string, unknown>[]; [key: string]: unknown };
  /** Is the candidate still waiting for fairness-audit rounds? Phones then fetch it to score it. */
  auditWanted(candidateVersion: number): boolean;
  /** The fairness report for a candidate so far, or null if no audit round has finished. */
  fairnessReport(candidateVersion: number): (AuditReport & { candidateVersion: number; activeVersion: number; rounds: number; roundsPlanned: number }) | null;
  close(): void;
}

const hashToken = (t: string) => createHash('sha256').update(t).digest('hex');
const exactKeys = (o: unknown, keys: string[]) =>
  typeof o === 'object' &&
  o !== null &&
  !Array.isArray(o) &&
  Object.keys(o).length === keys.length &&
  keys.every((k) => k in (o as object));

export function openSecAgg(
  path: string,
  deps: { config: Config; models: ModelStore; now: () => Date },
): SecAggCoordinator {
  const { config, models } = deps;
  const nowMs = () => deps.now().getTime();
  const phaseMs = config.secaggPhaseSeconds * 1000;

  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS secagg_rounds (
      id             TEXT PRIMARY KEY,
      model_version  INTEGER NOT NULL,
      phase          TEXT NOT NULL,
      threshold      INTEGER,
      deadline       INTEGER NOT NULL,
      note           TEXT,
      result_version INTEGER,
      u1 INTEGER, u2 INTEGER, u3 INTEGER, responders INTEGER,
      signed         INTEGER NOT NULL DEFAULT 0,
      epoch          TEXT,
      slot           INTEGER,
      epoch_key      TEXT
    );
    CREATE TABLE IF NOT EXISTS secagg_clients (
      round_id   TEXT NOT NULL,
      idx        INTEGER NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      c_pk       TEXT NOT NULL,
      s_pk       TEXT NOT NULL,
      shared     INTEGER NOT NULL DEFAULT 0,
      masked     TEXT,
      unmask     TEXT,
      advert     TEXT,
      device_pk  TEXT,
      consistency_sig TEXT,
      PRIMARY KEY (round_id, idx)
    );
    CREATE TABLE IF NOT EXISTS fairness_reports (
      candidate_version INTEGER PRIMARY KEY,
      active_version    INTEGER NOT NULL,
      sum               TEXT NOT NULL,
      phones            INTEGER NOT NULL,
      noise_var         REAL NOT NULL,
      rounds            INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS secagg_shares (
      round_id TEXT NOT NULL,
      from_idx INTEGER NOT NULL,
      to_idx   INTEGER NOT NULL,
      ct       TEXT NOT NULL,
      PRIMARY KEY (round_id, from_idx, to_idx)
    );
  `);

  // Databases created before signed rounds existed: add the new columns.
  for (const [table, col, type] of [
    ['secagg_rounds', 'signed', 'INTEGER NOT NULL DEFAULT 0'],
    ['secagg_clients', 'advert', 'TEXT'],
    ['secagg_clients', 'device_pk', 'TEXT'],
    ['secagg_clients', 'consistency_sig', 'TEXT'],
    ['secagg_rounds', 'epoch', 'TEXT'],
    ['secagg_rounds', 'slot', 'INTEGER'],
    ['secagg_rounds', 'epoch_key', 'TEXT'],
    ['secagg_rounds', 'purpose', "TEXT NOT NULL DEFAULT 'update'"],
    ['secagg_rounds', 'dim', 'INTEGER'],
    ['secagg_rounds', 'target_version', 'INTEGER'],
    ['secagg_rounds', 'sigma', 'REAL'],
  ]) {
    const cols = db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
    if (!cols.some((c) => c.name === col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${type}`);
  }
  const signedMode = !!config.secaggAuthorityKey;

  const q = {
    round: db.prepare('SELECT * FROM secagg_rounds WHERE id = ?'),
    openRound: db.prepare(
      `SELECT * FROM secagg_rounds WHERE phase IN ('advertise','share','masked','consistency','unmask') ORDER BY rowid DESC LIMIT 1`,
    ),
    recent: db.prepare('SELECT * FROM secagg_rounds ORDER BY rowid DESC LIMIT ?'),
    insertRound: db.prepare(
      `INSERT INTO secagg_rounds (id, model_version, phase, deadline, signed, epoch, slot, purpose, dim, target_version, sigma)
       VALUES (?, ?, 'advertise', ?, ?, ?, ?, ?, ?, ?, ?)`,
    ),
    auditsDone: db.prepare(`SELECT COUNT(*) AS n FROM secagg_rounds WHERE purpose = 'audit' AND target_version = ? AND phase = 'done'`),
    report: db.prepare('SELECT * FROM fairness_reports WHERE candidate_version = ?'),
    upsertReport: db.prepare(
      `INSERT INTO fairness_reports (candidate_version, active_version, sum, phones, noise_var, rounds) VALUES (?, ?, ?, ?, ?, 1)
       ON CONFLICT(candidate_version) DO UPDATE SET sum = excluded.sum, phones = phones + excluded.phones,
         noise_var = noise_var + excluded.noise_var, rounds = rounds + 1`,
    ),
    slotsUsed: db.prepare('SELECT COUNT(*) AS n FROM secagg_rounds WHERE signed = 1 AND epoch = ?'),
    setEpochKey: db.prepare('UPDATE secagg_rounds SET epoch_key = ? WHERE id = ? AND epoch_key IS NULL'),
    setPhase: db.prepare('UPDATE secagg_rounds SET phase = ?, deadline = ?, threshold = COALESCE(?, threshold) WHERE id = ?'),
    finish: db.prepare(
      'UPDATE secagg_rounds SET phase = ?, note = ?, result_version = ?, u1 = ?, u2 = ?, u3 = ?, responders = ? WHERE id = ?',
    ),
    clients: db.prepare('SELECT idx, c_pk, s_pk, shared, masked, unmask, advert, device_pk, consistency_sig FROM secagg_clients WHERE round_id = ? ORDER BY idx'),
    clientByToken: db.prepare(
      'SELECT idx, c_pk, s_pk, shared, masked, unmask, advert, device_pk, consistency_sig FROM secagg_clients WHERE round_id = ? AND token_hash = ?',
    ),
    insertClient: db.prepare(
      'INSERT INTO secagg_clients (round_id, idx, token_hash, c_pk, s_pk, advert, device_pk) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ),
    setShared: db.prepare('UPDATE secagg_clients SET shared = 1 WHERE round_id = ? AND idx = ?'),
    setMasked: db.prepare('UPDATE secagg_clients SET masked = ? WHERE round_id = ? AND idx = ?'),
    setConsistency: db.prepare('UPDATE secagg_clients SET consistency_sig = ? WHERE round_id = ? AND idx = ?'),
    setUnmask: db.prepare('UPDATE secagg_clients SET unmask = ? WHERE round_id = ? AND idx = ?'),
    insertShare: db.prepare('INSERT INTO secagg_shares (round_id, from_idx, to_idx, ct) VALUES (?, ?, ?, ?)'),
    inbox: db.prepare(
      `SELECT s.from_idx AS from_idx, s.ct AS ct FROM secagg_shares s
         JOIN secagg_clients c ON c.round_id = s.round_id AND c.idx = s.from_idx AND c.shared = 1
        WHERE s.round_id = ? AND s.to_idx = ? ORDER BY s.from_idx`,
    ),
    wipeClients: db.prepare('DELETE FROM secagg_clients WHERE round_id = ?'),
    wipeShares: db.prepare('DELETE FROM secagg_shares WHERE round_id = ?'),
  };

  const tx = <T>(fn: () => T): T => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const r = fn();
      db.exec('COMMIT');
      return r;
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  };

  const getRound = (id: string) => (q.round.get(id) as unknown as RoundRow | undefined) ?? null;
  const clientsOf = (id: string) => q.clients.all(id) as unknown as ClientRow[];
  const sets = (id: string) => {
    const all = clientsOf(id);
    const u2 = all.filter((c) => c.shared);
    const u3 = u2.filter((c) => c.masked !== null);
    const signers = u3.filter((c) => c.consistency_sig !== null);
    const responders = (getRound(id)?.signed ? signers : u3).filter((c) => c.unmask !== null);
    return { all, u2, u3, signers, responders };
  };

  /** End a round and delete everything it held except the counts. */
  function close(r: RoundRow, phase: 'done' | 'failed', note: string, resultVersion: number | null = null) {
    const s = sets(r.id);
    tx(() => {
      q.finish.run(phase, note, resultVersion, s.all.length, s.u2.length, s.u3.length, s.responders.length, r.id);
      q.wipeShares.run(r.id);
      q.wipeClients.run(r.id);
    });
  }

  const dimOf = (r: RoundRow) => r.dim ?? MODEL_DIM;

  /** An audit round's sum is added to the candidate's fairness report; nothing about the model changes. */
  function completeAudit(r: RoundRow, sum: number[], survivors: number, rosterSize: number) {
    const cand = models.candidate();
    if (!cand || cand.version !== r.target_version) return close(r, 'failed', 'The audited candidate was decided during the round');
    const prev = q.report.get(cand.version) as { sum: string } | undefined;
    const total = prev ? (JSON.parse(prev.sum) as number[]).map((x, i) => x + sum[i]) : sum;
    // Every survivor added noise of variance σ²/H; H = the honest phones guaranteed to be in the sum.
    const noiseVar = (survivors * r.sigma! ** 2) / honestContributors(rosterSize, r.threshold!);
    q.upsertReport.run(cand.version, r.model_version, JSON.stringify(total), survivors, noiseVar);
    close(r, 'done', `Fairness audit of v${cand.version}: ${survivors} devices`, cand.version);
  }

  function complete(r: RoundRow) {
    const s = sets(r.id);
    const roster: RosterEntry[] = s.all.map((c) => ({ index: c.idx, cPk: c.c_pk, sPk: c.s_pk }));
    let mean: number[];
    try {
      const sum = unmaskSum({
        roundId: r.id,
        dim: dimOf(r),
        threshold: r.threshold!,
        roster,
        u2: s.u2.map((c) => c.idx),
        u3: s.u3.map((c) => c.idx),
        masked: new Map(s.u3.map((c) => [c.idx, JSON.parse(c.masked!) as number[]])),
        responses: new Map(s.responders.map((c) => [c.idx, JSON.parse(c.unmask!) as UnmaskMessage])),
      });
      if (r.purpose === 'audit') return completeAudit(r, decode(sum).map((x) => x / AUDIT_SCALE), s.u3.length, s.all.length);
      mean = decode(sum).map((x) => x / s.u3.length);
    } catch (e) {
      return close(r, 'failed', `Unmasking failed: ${(e as Error).message}`);
    }
    const active = models.active();
    if (models.candidate()) return close(r, 'failed', 'A candidate is already awaiting review');
    // Honest clients clamp every coordinate to ±CLAMP, so a mean outside that means someone sent garbage.
    const result = mean.some((x) => Math.abs(x) > CLAMP)
      ? ({ ok: false, reason: 'aggregate is outside the range honest clients can produce', clients: s.u3.length } as const)
      : applyMeanUpdate({ version: active.version, weights: active.weights }, mean, s.u3.length, {
          learningRate: config.flLearningRate,
          trim: 0,
          maxStepNorm: config.flMaxStepNorm,
          maxAbsWeight: 10,
        });
    const outcome = recordRoundResult(models, active, result, 'Secure aggregation. ');
    const version = outcome.ran ? ('candidate' in outcome ? outcome.candidate : outcome.rejected).version : null;
    close(r, 'done', result.ok ? 'Candidate created' : `Rejected: ${result.reason}`, version);
  }

  /**
   * Move a round forward if its phase is complete or its deadline has passed.
   * Everything here is synchronous, so requests in one process cannot interleave.
   * (No outer transaction: completing a round writes to the model store's own connection.)
   */
  function advance(id: string): RoundRow | null {
    for (let guard = 0; guard < 6; guard++) {
      const r = getRound(id);
      if (!r || !OPEN_PHASES.includes(r.phase)) return r;
      if (r.model_version !== models.active().version) {
        close(r, 'failed', 'The shared model changed during the round');
        continue;
      }
      if (r.purpose === 'audit' && models.candidate()?.version !== r.target_version) {
        close(r, 'failed', 'The audited candidate was decided during the round');
        continue;
      }
      if (r.purpose === 'update' && models.candidate()) {
        close(r, 'failed', 'A candidate is awaiting review');
        continue;
      }
      const s = sets(r.id);
      const expired = nowMs() >= r.deadline;
      const next = nowMs() + phaseMs;
      const t = r.threshold ?? 0;
      if (r.phase === 'advertise') {
        // A signed round belongs to one day's slot; credentials for it are worthless tomorrow.
        if (r.signed && r.epoch !== epochOf(deps.now())) {
          close(r, 'failed', `The day ended with only ${s.all.length} devices joined`);
          continue;
        }
        if (s.all.length < config.roundSize && !expired) return r;
        if (s.all.length < config.secaggMinClients && r.signed) {
          // Each phone has one credential per slot, and those who joined have spent theirs.
          // Wait for more devices rather than burning the slot.
          q.setPhase.run('advertise', next, null, r.id);
          return getRound(r.id);
        }
        if (s.all.length < config.secaggMinClients) {
          close(r, 'failed', `Only ${s.all.length} devices joined (minimum ${config.secaggMinClients})`);
          continue;
        }
        const t1 = r.signed ? signedThreshold(s.all.length) : plainThreshold(s.all.length);
        q.setPhase.run('share', next, t1, r.id);
      } else if (r.phase === 'share') {
        if (s.u2.length < s.all.length && !expired) return r;
        if (s.u2.length < t) close(r, 'failed', `Too many devices left before sharing keys (${s.u2.length} < ${t})`);
        else q.setPhase.run('masked', next, null, r.id);
      } else if (r.phase === 'masked') {
        if (s.u3.length < s.u2.length && !expired) return r;
        if (s.u3.length < t) close(r, 'failed', `Too many devices left before sending updates (${s.u3.length} < ${t})`);
        else q.setPhase.run(r.signed ? 'consistency' : 'unmask', next, null, r.id);
      } else if (r.phase === 'consistency') {
        if (s.signers.length < s.u3.length && !expired) return r;
        if (s.signers.length < t)
          close(r, 'failed', `Too few devices confirmed the survivor list (${s.signers.length} < ${t})`);
        else q.setPhase.run('unmask', next, null, r.id);
      } else if (r.phase === 'unmask') {
        if (s.responders.length < (r.signed ? s.signers : s.u3).length && !expired) return r;
        if (s.responders.length < t) close(r, 'failed', `Too few devices helped unmask (${s.responders.length} < ${t})`);
        else complete(r);
      }
    }
    return getRound(id);
  }

  /** Load a round for a participant request: advance it, then authenticate the token. */
  function forClient(roundId: string, token: string) {
    const r = advance(roundId);
    if (!r) return { error: err(404, 'no such round') };
    if (!OPEN_PHASES.includes(r.phase)) return { error: err(410, `round is ${r.phase}`, { phase: r.phase }) };
    const me = token ? (q.clientByToken.get(roundId, hashToken(token)) as unknown as ClientRow | undefined) : undefined;
    if (!me) return { error: err(404, 'unknown participant') };
    return { r, me };
  }
  function auditWanted(candidateVersion: number) {
    return config.flMode === 'secure' && config.auditRounds > 0 && (q.auditsDone.get(candidateVersion) as { n: number }).n < config.auditRounds;
  }
  const tooEarly = (r: RoundRow) => err(425, 'not yet', { phase: r.phase });
  const before = (r: RoundRow, phase: Phase) => ORDER.indexOf(r.phase) < ORDER.indexOf(phase);

  return {
    current() {
      if (config.flMode !== 'secure') return ok({ round: null, reason: 'secure aggregation is off' });
      let open = q.openRound.get() as unknown as RoundRow | undefined;
      if (open) {
        const r = advance(open.id);
        open = r && OPEN_PHASES.includes(r.phase) ? r : undefined;
      }
      if (!open) {
        const cand = models.candidate();
        const audit = cand ? auditWanted(cand.version) : false;
        if (cand && !audit) return ok({ round: null, reason: 'a candidate model is awaiting review' });
        let epoch: string | null = null;
        let slot: number | null = null;
        if (signedMode) {
          epoch = epochOf(deps.now());
          slot = (q.slotsUsed.get(epoch) as { n: number }).n;
          if (slot >= TOKEN_SLOTS) return ok({ round: null, reason: 'all of today’s rounds have run' });
        }
        const id = randomUUID();
        q.insertRound.run(
          id,
          models.active().version,
          nowMs() + phaseMs,
          signedMode ? 1 : 0,
          epoch,
          slot,
          audit ? 'audit' : 'update',
          audit ? AUDIT_DIM : MODEL_DIM,
          audit ? cand!.version : null,
          audit ? AUDIT_SENSITIVITY / config.auditNoiseRatio : null,
        );
        open = getRound(id)!;
      }
      return ok({
        round: {
          id: open.id,
          phase: open.phase,
          modelVersion: open.model_version,
          dim: dimOf(open),
          purpose: open.purpose,
          ...(open.purpose === 'audit' ? { targetVersion: open.target_version, sigma: open.sigma } : {}),
          signed: !!open.signed,
          ...(open.signed ? { epoch: open.epoch, slot: open.slot } : {}),
          secondsLeft: Math.max(0, Math.round((open.deadline - nowMs()) / 1000)),
        },
      });
    },

    advertise(roundId, body) {
      const r = advance(roundId);
      if (!r) return err(404, 'no such round');
      if (r.phase !== 'advertise') return err(410, 'round is no longer accepting devices', { phase: r.phase });
      const fields = r.signed ? ['cPk', 'sPk', 'token', 'epochKey', 'sig'] : ['cPk', 'sPk'];
      if (!exactKeys(body, fields)) return err(422, `body must be exactly { ${fields.join(', ')} }`);
      const { cPk, sPk, token: cred, epochKey, sig } = body as {
        cPk: unknown;
        sPk: unknown;
        token?: unknown;
        epochKey?: unknown;
        sig?: unknown;
      };
      if (typeof cPk !== 'string' || typeof sPk !== 'string' || !HEX32.test(cPk) || !HEX32.test(sPk) || cPk === sPk)
        return err(422, 'cPk and sPk must be distinct 32-byte hex keys');
      let devicePk: string | null = null;
      let keyJson: string | null = null;
      if (r.signed) {
        // Checked here only to turn junk away early; every phone checks the roster again itself.
        if (
          !exactKeys(epochKey, ['epoch', 'slot', 'pk', 'sig']) ||
          !verifyEpochKey(epochKey, config.secaggAuthorityKey!) ||
          epochKey.epoch !== r.epoch ||
          epochKey.slot !== r.slot
        )
          return err(422, `a key for today’s slot ${r.slot} from the authority is required`);
        keyJson = JSON.stringify({ epoch: epochKey.epoch, slot: epochKey.slot, pk: epochKey.pk, sig: epochKey.sig });
        if (r.epoch_key && JSON.parse(r.epoch_key).pk !== epochKey.pk) return err(422, 'slot key differs from this round’s');
        if (!exactKeys(cred, ['epoch', 'slot', 'ekPk', 'sig']) || !verifyToken(cred, epochKey as EpochKeyStatement))
          return err(422, 'a valid credential for this round is required');
        devicePk = cred.ekPk;
        if (!verifyAdvert(devicePk, sig, roundId, cPk, sPk)) return err(422, 'advert signature is invalid');
      }
      const token = randomBytes(24).toString('base64url');
      const res = tx(() => {
        const all = clientsOf(roundId);
        if (all.length >= config.roundSize) return null;
        if (all.some((c) => [c.c_pk, c.s_pk].some((k) => k === cPk || k === sPk))) return 'dup' as const;
        if (devicePk && all.some((c) => c.device_pk === devicePk)) return 'dupDevice' as const;
        if (keyJson) q.setEpochKey.run(keyJson, roundId);
        const index = all.length + 1;
        const advert = r.signed ? JSON.stringify({ token: cred, sig }) : null;
        q.insertClient.run(roundId, index, hashToken(token), cPk, sPk, advert, devicePk);
        return index;
      });
      if (res === 'dup') return err(409, 'keys already used in this round');
      if (res === 'dupDevice') return err(409, 'this credential has already been used in this round');
      if (res === null) return err(410, 'round is full', { phase: 'share' });
      advance(roundId); // the round may now be full
      return ok({ index: res, token }, 201);
    },

    roster(roundId, token) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (before(c.r, 'share')) return tooEarly(c.r);
      return ok({
        threshold: c.r.threshold,
        ...(c.r.epoch_key ? { epochKey: JSON.parse(c.r.epoch_key) } : {}),
        clients: clientsOf(roundId).map((x) => ({
          index: x.idx,
          cPk: x.c_pk,
          sPk: x.s_pk,
          ...(x.advert ? (JSON.parse(x.advert) as object) : {}),
        })),
      });
    },

    submitShares(roundId, token, body) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (c.r.phase !== 'share') return before(c.r, 'share') ? tooEarly(c.r) : err(410, 'sharing has closed', { phase: c.r.phase });
      if (c.me.shared) return err(409, 'already submitted');
      if (!exactKeys(body, ['shares']) || !Array.isArray((body as { shares: unknown }).shares))
        return err(422, 'body must be exactly { shares: [...] }');
      const shares = (body as { shares: unknown[] }).shares;
      const peers = clientsOf(roundId).map((x) => x.idx).filter((i) => i !== c.me.idx);
      const seen = new Set<number>();
      for (const s of shares) {
        if (!exactKeys(s, ['to', 'ct'])) return err(422, 'each share must be exactly { to, ct }');
        const { to, ct } = s as { to: unknown; ct: unknown };
        if (typeof to !== 'number' || !peers.includes(to) || seen.has(to)) return err(422, 'shares must go to each other device exactly once');
        if (typeof ct !== 'string' || ct.length !== SHARE_CT_HEX_LENGTH || !/^[0-9a-f]+$/.test(ct))
          return err(422, 'malformed ciphertext');
        seen.add(to);
      }
      if (seen.size !== peers.length) return err(422, 'shares must go to each other device exactly once');
      tx(() => {
        for (const s of shares as { to: number; ct: string }[]) q.insertShare.run(roundId, c.me.idx, s.to, s.ct);
        q.setShared.run(roundId, c.me.idx);
      });
      advance(roundId);
      return ok({ accepted: true }, 201);
    },

    inbox(roundId, token) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (before(c.r, 'masked')) return tooEarly(c.r);
      if (!c.me.shared) return err(410, 'you did not share keys in time');
      const u2 = clientsOf(roundId).filter((x) => x.shared).map((x) => x.idx);
      const shares = (q.inbox.all(roundId, c.me.idx) as { from_idx: number; ct: string }[]).map((s) => ({
        from: s.from_idx,
        ct: s.ct,
      }));
      return ok({ u2, shares });
    },

    submitMasked(roundId, token, body) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (c.r.phase !== 'masked') return before(c.r, 'masked') ? tooEarly(c.r) : err(410, 'updates have closed', { phase: c.r.phase });
      if (!c.me.shared) return err(410, 'you did not share keys in time');
      if (c.me.masked !== null) return err(409, 'already submitted');
      const m = (body as { masked?: unknown })?.masked;
      if (
        !exactKeys(body, ['masked']) ||
        !Array.isArray(m) ||
        m.length !== dimOf(c.r) ||
        !m.every((v) => Number.isInteger(v) && v >= 0 && v < 2 ** 32)
      )
        return err(422, `masked must be ${dimOf(c.r)} unsigned 32-bit integers`);
      q.setMasked.run(JSON.stringify(m), roundId, c.me.idx);
      advance(roundId);
      return ok({ accepted: true }, 201);
    },

    survivors(roundId, token) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (before(c.r, c.r.signed ? 'consistency' : 'unmask')) return tooEarly(c.r);
      if (c.me.masked === null) return err(410, 'you did not send an update in time');
      return ok({ u3: sets(roundId).u3.map((x) => x.idx) });
    },

    submitConsistency(roundId, token, body) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (!c.r.signed) return err(404, 'this round is not signed');
      if (c.r.phase !== 'consistency')
        return before(c.r, 'consistency') ? tooEarly(c.r) : err(410, 'the consistency check has closed', { phase: c.r.phase });
      if (c.me.masked === null) return err(410, 'you did not send an update in time');
      if (c.me.consistency_sig !== null) return err(409, 'already submitted');
      const sig = (body as { sig?: unknown })?.sig;
      const u3 = sets(roundId).u3.map((x) => x.idx);
      if (!exactKeys(body, ['sig']) || typeof sig !== 'string' || !HEX64.test(sig) || !verifyConsistency(c.me.device_pk!, sig, roundId, u3))
        return err(422, 'signature does not match the survivor list');
      q.setConsistency.run(sig, roundId, c.me.idx);
      advance(roundId);
      return ok({ accepted: true }, 201);
    },

    consistencyProof(roundId, token) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (!c.r.signed) return err(404, 'this round is not signed');
      if (before(c.r, 'unmask')) return tooEarly(c.r);
      if (c.me.consistency_sig === null) return err(410, 'you did not confirm the survivor list in time');
      const s = sets(roundId);
      return ok({
        u3: s.u3.map((x) => x.idx),
        signatures: s.signers.map((x) => ({ index: x.idx, sig: x.consistency_sig! })),
      });
    },

    submitUnmask(roundId, token, body) {
      const c = forClient(roundId, token);
      if (c.error) return c.error;
      if (c.r.phase !== 'unmask') return before(c.r, 'unmask') ? tooEarly(c.r) : err(410, 'unmasking has closed');
      if (c.me.masked === null) return err(410, 'you did not send an update in time');
      if (c.me.unmask !== null) return err(409, 'already submitted');
      if (c.r.signed && c.me.consistency_sig === null) return err(410, 'you did not confirm the survivor list in time');
      const s = sets(roundId);
      const u3 = s.u3.map((x) => x.idx);
      const dropped = s.u2.map((x) => x.idx).filter((i) => !u3.includes(i));
      if (!exactKeys(body, ['bShares', 'sShares'])) return err(422, 'body must be exactly { bShares, sShares }');
      const { bShares, sShares } = body as { bShares: unknown; sShares: unknown };
      const check = (list: unknown, expected: number[]) =>
        Array.isArray(list) &&
        list.length === expected.length &&
        list.every((x) => exactKeys(x, ['of', 'share']) && typeof x.share === 'string' && HEX32.test(x.share)) &&
        expected.every((i) => (list as { of: unknown }[]).some((x) => x.of === i));
      // Exactly one b share per survivor and one s share per dropout: the server may never get both for anyone.
      if (!check(bShares, u3) || !check(sShares, dropped))
        return err(422, 'shares must cover exactly the survivors (b) and the dropouts (s)');
      q.setUnmask.run(JSON.stringify({ bShares, sShares }), roundId, c.me.idx);
      advance(roundId);
      return ok({ accepted: true }, 201);
    },

    status() {
      const cur = q.openRound.get() as unknown as RoundRow | undefined;
      const live = cur ? advance(cur.id) : null;
      const counts =
        live && OPEN_PHASES.includes(live.phase)
          ? (() => {
              const s = sets(live.id);
              return {
                phase: live.phase,
                purpose: live.purpose,
                modelVersion: live.model_version,
                joined: s.all.length,
                sharedKeys: s.u2.length,
                sentUpdates: s.u3.length,
                confirmed: live.signed ? s.signers.length : null,
                helpedUnmask: s.responders.length,
                threshold: live.threshold,
                slot: live.signed ? live.slot : null,
                secondsLeft: Math.max(0, Math.round((live.deadline - nowMs()) / 1000)),
              };
            })()
          : null;
      const recent = (q.recent.all(10) as unknown as RoundRow[])
        .filter((r) => !OPEN_PHASES.includes(r.phase))
        .map((r) => ({
          outcome: r.phase,
          purpose: r.purpose,
          modelVersion: r.model_version,
          joined: r.u1,
          sharedKeys: r.u2,
          sentUpdates: r.u3,
          helpedUnmask: r.responders,
          resultVersion: r.result_version,
          note: r.note,
        }));
      return {
        mode: config.flMode,
        signed: signedMode,
        slotsPerDay: signedMode ? TOKEN_SLOTS : null,
        slotsUsedToday: signedMode ? (q.slotsUsed.get(epochOf(deps.now())) as { n: number }).n : null,
        minClients: config.secaggMinClients,
        maxClients: config.roundSize,
        phaseSeconds: config.secaggPhaseSeconds,
        current: counts,
        recent,
      };
    },

    auditWanted,

    fairnessReport(version) {
      const row = q.report.get(version) as
        | { candidate_version: number; active_version: number; sum: string; phones: number; noise_var: number; rounds: number }
        | undefined;
      if (!row) return null;
      return {
        candidateVersion: row.candidate_version,
        activeVersion: row.active_version,
        rounds: row.rounds,
        roundsPlanned: config.auditRounds,
        ...auditReport(JSON.parse(row.sum), { phones: row.phones, noiseVar: row.noise_var }),
      };
    },

    close() {
      db.close();
    },
  };
}
