export interface Config {
  port: number;
  dbPath: string;
  /** Bearer tokens the app uses to submit triggers (one per institution/app build). */
  ingestKeys: string[];
  /** Bearer tokens for support-team dashboards reading aggregates. */
  staffKeys: string[];
  /** Cohort-weeks with fewer reports than this are never published. */
  minReports: number;
  /** Only these ε values are accepted, so every report in an aggregate can be debiased the same way. */
  allowedEpsilons: number[];
  /** Optional allow-list of cohort buckets. Empty = accept any well-formed bucket. */
  allowedCohorts: string[];
  /** How many past ISO weeks a trigger may refer to (stops back-filling old weeks). */
  maxWeekAge: number;
  /** Max trigger submissions per client per minute (in-memory, never persisted). */
  rateLimitPerMinute: number;
  /** Only trust X-Forwarded-For when running behind a proxy you control; otherwise clients can spoof it. */
  trustProxy: boolean;
  /** Browser origins allowed to call the API (only needed for web builds/dashboards; native apps ignore CORS). */
  corsOrigins: string[];
}

const list = (v: string | undefined) =>
  (v ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const ingestKeys = list(env.INGEST_KEYS);
  const staffKeys = list(env.STAFF_KEYS);
  if (ingestKeys.length === 0 || staffKeys.length === 0) {
    throw new Error('INGEST_KEYS and STAFF_KEYS must both be set (comma-separated bearer tokens).');
  }
  if (ingestKeys.some((k) => staffKeys.includes(k))) {
    throw new Error('An ingest key must never also be a staff key.');
  }
  return {
    port: Number(env.PORT ?? 8787),
    dbPath: env.DB_PATH ?? './data/triggers.db',
    ingestKeys,
    staffKeys,
    minReports: Number(env.MIN_REPORTS ?? 50),
    allowedEpsilons: list(env.ALLOWED_EPSILONS ?? '3').map(Number),
    allowedCohorts: list(env.ALLOWED_COHORTS),
    maxWeekAge: Number(env.MAX_WEEK_AGE ?? 4),
    rateLimitPerMinute: Number(env.RATE_LIMIT_PER_MINUTE ?? 30),
    trustProxy: env.TRUST_PROXY === 'true',
    corsOrigins: list(env.CORS_ORIGINS),
  };
}
