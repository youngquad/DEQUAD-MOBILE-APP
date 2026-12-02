/**
 * Storage. Deliberately minimal: one row per trigger, containing only the
 * already-privatised fields. No IP address, no user agent, no arrival
 * timestamp (arrival time could be used to link a report to a device), no
 * row ordering guarantees exposed through the API.
 */
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { NudgeTrigger } from '../../src/core/types';

export interface TriggerStore {
  insertMany(triggers: NudgeTrigger[]): void;
  forCohortWeek(cohort: string, isoWeek: string): NudgeTrigger[];
  weeksForCohort(cohort: string, limit: number): string[];
  /** Cohorts with at least `min` reports in some single week. */
  publishableCohorts(min: number): string[];
  close(): void;
}

export function openStore(path: string): TriggerStore {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS triggers (
      cohort_bucket  TEXT    NOT NULL,
      iso_week       TEXT    NOT NULL,
      risk_band      TEXT    NOT NULL,
      primary_factor TEXT    NOT NULL,
      intervention   TEXT    NOT NULL,
      epsilon        REAL    NOT NULL,
      schema_version INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS triggers_cohort_week ON triggers (cohort_bucket, iso_week);
  `);

  const insert = db.prepare(
    `INSERT INTO triggers (cohort_bucket, iso_week, risk_band, primary_factor, intervention, epsilon, schema_version)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  );
  const select = db.prepare(
    `SELECT cohort_bucket, iso_week, risk_band, primary_factor, intervention, epsilon, schema_version
     FROM triggers WHERE cohort_bucket = ? AND iso_week = ?`,
  );
  const weeks = db.prepare(
    `SELECT DISTINCT iso_week FROM triggers WHERE cohort_bucket = ? ORDER BY iso_week DESC LIMIT ?`,
  );

  const publishable = db.prepare(
    `SELECT DISTINCT cohort_bucket FROM (
       SELECT cohort_bucket, iso_week, COUNT(*) AS n FROM triggers GROUP BY cohort_bucket, iso_week
     ) WHERE n >= ? ORDER BY cohort_bucket`,
  );

  return {
    publishableCohorts(min) {
      return (publishable.all(min) as { cohort_bucket: string }[]).map((r) => r.cohort_bucket);
    },
    insertMany(triggers) {
      db.exec('BEGIN');
      try {
        for (const t of triggers) {
          insert.run(t.cohortBucket, t.isoWeek, t.riskBand, t.primaryFactor, t.intervention, t.epsilon, t.schemaVersion);
        }
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
    forCohortWeek(cohort, isoWeek) {
      return (select.all(cohort, isoWeek) as Record<string, unknown>[]).map((r) => ({
        schemaVersion: 1,
        cohortBucket: r.cohort_bucket as string,
        isoWeek: r.iso_week as string,
        riskBand: r.risk_band as NudgeTrigger['riskBand'],
        primaryFactor: r.primary_factor as NudgeTrigger['primaryFactor'],
        intervention: r.intervention as NudgeTrigger['intervention'],
        epsilon: r.epsilon as number,
      }));
    },
    weeksForCohort(cohort, limit) {
      return (weeks.all(cohort, limit) as { iso_week: string }[]).map((r) => r.iso_week);
    },
    close() {
      db.close();
    },
  };
}
