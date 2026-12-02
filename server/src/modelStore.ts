/**
 * Storage for the shared risk model and pending federated updates.
 *
 * Updates hold only the noised delta and the bucketed example count: no
 * device ID, IP or arrival timestamp. They are deleted once a round consumes
 * them or the model version they target is retired.
 */
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DEFAULT_MODEL, type RiskModel } from '../../src/core/risk';

export type ModelStatus = 'active' | 'candidate' | 'retired' | 'rejected';

export interface ModelRecord {
  version: number;
  weights: number[];
  status: ModelStatus;
  parentVersion: number | null;
  clients: number | null;
  stepNorm: number | null;
  note: string | null;
  createdOn: string; // date only
}

export interface ModelStore {
  active(): ModelRecord;
  candidate(): ModelRecord | null;
  history(limit: number): ModelRecord[];
  get(version: number): ModelRecord | null;
  nextVersion(): number;
  addUpdates(modelVersion: number, updates: { delta: number[]; exampleBucket: number }[]): void;
  pendingCount(modelVersion: number): number;
  /** Removes and returns all pending deltas for a version, atomically. */
  takeUpdates(modelVersion: number): number[][];
  dropUpdates(modelVersion: number): void;
  insertModel(rec: Omit<ModelRecord, 'createdOn'>): void;
  setStatus(version: number, status: ModelStatus, note?: string): void;
  /** Candidate → active, previous active → retired, stale updates dropped. One transaction. */
  promote(version: number): void;
  close(): void;
}

const today = () => new Date().toISOString().slice(0, 10);

export function openModelStore(path: string): ModelStore {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS models (
      version        INTEGER PRIMARY KEY,
      weights        TEXT    NOT NULL,
      status         TEXT    NOT NULL CHECK (status IN ('active','candidate','retired','rejected')),
      parent_version INTEGER,
      clients        INTEGER,
      step_norm      REAL,
      note           TEXT,
      created_on     TEXT    NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS one_active ON models (status) WHERE status = 'active';
    CREATE UNIQUE INDEX IF NOT EXISTS one_candidate ON models (status) WHERE status = 'candidate';
    CREATE TABLE IF NOT EXISTS model_updates (
      model_version  INTEGER NOT NULL,
      delta          TEXT    NOT NULL,
      example_bucket INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS model_updates_version ON model_updates (model_version);
  `);

  const row = (r: Record<string, unknown> | undefined): ModelRecord | null =>
    r
      ? {
          version: r.version as number,
          weights: JSON.parse(r.weights as string) as number[],
          status: r.status as ModelStatus,
          parentVersion: (r.parent_version as number | null) ?? null,
          clients: (r.clients as number | null) ?? null,
          stepNorm: (r.step_norm as number | null) ?? null,
          note: (r.note as string | null) ?? null,
          createdOn: r.created_on as string,
        }
      : null;

  const q = {
    byStatus: db.prepare(`SELECT * FROM models WHERE status = ?`),
    byVersion: db.prepare(`SELECT * FROM models WHERE version = ?`),
    history: db.prepare(`SELECT * FROM models ORDER BY version DESC LIMIT ?`),
    maxVersion: db.prepare(`SELECT COALESCE(MAX(version), 0) AS v FROM models`),
    insertModel: db.prepare(
      `INSERT INTO models (version, weights, status, parent_version, clients, step_norm, note, created_on)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ),
    setStatus: db.prepare(`UPDATE models SET status = ?, note = COALESCE(?, note) WHERE version = ?`),
    addUpdate: db.prepare(`INSERT INTO model_updates (model_version, delta, example_bucket) VALUES (?, ?, ?)`),
    pending: db.prepare(`SELECT COUNT(*) AS n FROM model_updates WHERE model_version = ?`),
    selectUpdates: db.prepare(`SELECT delta FROM model_updates WHERE model_version = ?`),
    deleteUpdates: db.prepare(`DELETE FROM model_updates WHERE model_version = ?`),
  };

  const tx = <T>(fn: () => T): T => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      db.exec('COMMIT');
      return out;
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  };

  const store: ModelStore = {
    active() {
      const r = row(q.byStatus.get('active') as Record<string, unknown> | undefined);
      if (!r) throw new Error('no active model');
      return r;
    },
    candidate() {
      return row(q.byStatus.get('candidate') as Record<string, unknown> | undefined);
    },
    history(limit) {
      return (q.history.all(limit) as Record<string, unknown>[]).map((r) => row(r)!);
    },
    get(version) {
      return row(q.byVersion.get(version) as Record<string, unknown> | undefined);
    },
    nextVersion() {
      return (q.maxVersion.get() as { v: number }).v + 1;
    },
    addUpdates(modelVersion, updates) {
      tx(() => {
        for (const u of updates) q.addUpdate.run(modelVersion, JSON.stringify(u.delta), u.exampleBucket);
      });
    },
    pendingCount(modelVersion) {
      return (q.pending.get(modelVersion) as { n: number }).n;
    },
    takeUpdates(modelVersion) {
      return tx(() => {
        const rows = q.selectUpdates.all(modelVersion) as { delta: string }[];
        q.deleteUpdates.run(modelVersion);
        return rows.map((r) => JSON.parse(r.delta) as number[]);
      });
    },
    dropUpdates(modelVersion) {
      q.deleteUpdates.run(modelVersion);
    },
    insertModel(rec) {
      q.insertModel.run(
        rec.version,
        JSON.stringify(rec.weights),
        rec.status,
        rec.parentVersion,
        rec.clients,
        rec.stepNorm,
        rec.note,
        today(),
      );
    },
    setStatus(version, status, note) {
      q.setStatus.run(status, note ?? null, version);
    },
    promote(version) {
      tx(() => {
        const prev = store.active();
        q.setStatus.run('retired', null, prev.version);
        q.setStatus.run('active', null, version);
        q.deleteUpdates.run(prev.version);
      });
    },
    close() {
      db.close();
    },
  };

  // First run: seed the hand-set starting model as the active version.
  if ((q.maxVersion.get() as { v: number }).v === 0) {
    const m: RiskModel = DEFAULT_MODEL;
    store.insertModel({
      version: m.version,
      weights: m.weights,
      status: 'active',
      parentVersion: null,
      clients: null,
      stepNorm: null,
      note: 'Initial hand-set weights',
    });
  }
  return store;
}
