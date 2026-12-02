import { MAX_AUDIT_RATIO } from '../../src/core/audit';
import { DEFAULT_CLIENT_POLICY } from '../../src/core/secagg/protocol';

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
  /** Keys allowed to promote or reject model candidates (also allowed to read). Empty = promotion disabled. */
  adminKeys: string[];
  /** Federated learning: updates needed to run a round. */
  roundSize: number;
  /** DP parameters clients must use. Updates claiming other values are rejected. */
  flClipNorm: number;
  flNoiseMultiplier: number;
  flLearningRate: number;
  /** Fraction trimmed from each end, per coordinate, in the robust mean. */
  flTrim: number;
  flMaxStepNorm: number;
  /** Stop accepting updates for a version once this many are waiting (e.g. while a candidate awaits review). */
  flMaxPending: number;
  /**
   * How updates are combined. 'plain': the server sees each noised update and
   * uses a trimmed mean (robust to a minority of poisoned updates).
   * 'secure': secure aggregation, so the server only sees the sum, but the
   * trimmed-mean defence is not possible. See README.
   */
  flMode: 'plain' | 'secure';
  /** Secure mode: a round is cancelled if fewer devices than this join. */
  secaggMinClients: number;
  /** Secure mode: how long each phase waits for devices. */
  secaggPhaseSeconds: number;
  /**
   * Enrolment authority's Ed25519 public key (hex). When set, secure rounds are SIGNED (malicious-server model):
   * every phone needs a device certificate, and phones verify each other rather than trusting this server.
   */
  secaggAuthorityKey: string | null;
  /**
   * Oblivious HTTP gateway key (X25519 secret, hex) and its key ID. When set, the server also accepts requests
   * encapsulated by phones and forwarded by a separately run relay (POST /ohttp), so it never learns phones'
   * network addresses. Null = no gateway.
   */
  ohttpKey: { keyId: number; secretKey: string } | null;
  /**
   * Secure mode: how many fairness-audit rounds to run for each candidate model before it is promoted
   * (each phone takes part at most once per candidate). 0 = no audits.
   */
  auditRounds: number;
  /** Δ/σ for audit rounds: the noise each audit adds, as charged to phones' privacy ledgers. Phones refuse above 1. */
  auditNoiseRatio: number;
  /**
   * Transparency log signing key (Ed25519 secret, hex). When set, the server keeps a public append-only log of
   * models, candidates, round slot keys and its OHTTP key, and hands phones inclusion proofs. Null = no log.
   */
  logKey: string | null;
  /** Witnesses whose cosignatures the log accepts (Ed25519 public keys, hex). */
  logWitnessKeys: string[];
  /** Per-source budget for POST /ohttp. All phones arrive from the relay's few addresses, so it must be large. */
  ohttpRateLimitPerMinute: number;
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
  const adminKeys = list(env.ADMIN_KEYS);
  if (ingestKeys.some((k) => staffKeys.includes(k) || adminKeys.includes(k))) {
    throw new Error('An ingest key must never also be a staff or admin key.');
  }
  const roundSize = Number(env.FL_ROUND_SIZE ?? 100);
  const flMode = env.FL_MODE ?? 'plain';
  if (flMode !== 'plain' && flMode !== 'secure') throw new Error("FL_MODE must be 'plain' or 'secure'.");
  const secaggMinClients = Number(env.SECAGG_MIN_CLIENTS ?? 20);
  if (flMode === 'secure') {
    if (roundSize > 255) throw new Error('FL_ROUND_SIZE must be at most 255 when FL_MODE=secure.');
    // Phones refuse rounds below their own floor, so a lower server setting would only produce failed rounds.
    if (secaggMinClients < DEFAULT_CLIENT_POLICY.minClients || secaggMinClients > roundSize)
      throw new Error(`SECAGG_MIN_CLIENTS must be between ${DEFAULT_CLIENT_POLICY.minClients} and FL_ROUND_SIZE.`);
  }
  if (env.AUTHORITY_SECRET_KEY)
    throw new Error('AUTHORITY_SECRET_KEY must not be given to this server: run the enrolment authority separately.');
  const secaggAuthorityKey = env.SECAGG_AUTHORITY_KEY?.trim().toLowerCase() || null;
  if (secaggAuthorityKey && !/^[0-9a-f]{64}$/.test(secaggAuthorityKey))
    throw new Error('SECAGG_AUTHORITY_KEY must be a 32-byte hex Ed25519 public key.');
  const ohttpSecret = env.OHTTP_KEY?.trim().toLowerCase() || null;
  if (ohttpSecret && !/^[0-9a-f]{64}$/.test(ohttpSecret)) throw new Error('OHTTP_KEY must be a 32-byte hex X25519 secret key.');
  const ohttpKeyId = Number(env.OHTTP_KEY_ID ?? 1);
  if (!Number.isInteger(ohttpKeyId) || ohttpKeyId < 0 || ohttpKeyId > 255) throw new Error('OHTTP_KEY_ID must be 0–255.');
  const auditRounds = Number(env.AUDIT_ROUNDS ?? 3);
  if (!Number.isInteger(auditRounds) || auditRounds < 0) throw new Error('AUDIT_ROUNDS must be a whole number.');
  const auditNoiseRatio = Number(env.AUDIT_NOISE_RATIO ?? MAX_AUDIT_RATIO);
  if (!(auditNoiseRatio > 0 && auditNoiseRatio <= MAX_AUDIT_RATIO))
    throw new Error(`AUDIT_NOISE_RATIO must be above 0 and at most ${MAX_AUDIT_RATIO} (phones refuse less noise).`);
  const logKey = env.LOG_KEY?.trim().toLowerCase() || null;
  if (logKey && !/^[0-9a-f]{64}$/.test(logKey)) throw new Error('LOG_KEY must be a 32-byte hex Ed25519 secret key.');
  const logWitnessKeys = list(env.LOG_WITNESS_KEYS).map((k) => k.toLowerCase());
  if (!logWitnessKeys.every((k) => /^[0-9a-f]{64}$/.test(k))) throw new Error('LOG_WITNESS_KEYS must be 32-byte hex Ed25519 public keys.');
  if (env.WITNESS_KEY) throw new Error('WITNESS_KEY belongs to a witness: run it separately (npm run witness).');
  if (env.RELAY_GATEWAY_URL) throw new Error('RELAY_GATEWAY_URL belongs to the relay: run the OHTTP relay separately.');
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
    adminKeys,
    roundSize,
    flClipNorm: Number(env.FL_CLIP_NORM ?? 1),
    flNoiseMultiplier: Number(env.FL_NOISE_MULTIPLIER ?? 1),
    flLearningRate: Number(env.FL_LEARNING_RATE ?? 0.5),
    flTrim: Number(env.FL_TRIM ?? 0.1),
    flMaxStepNorm: Number(env.FL_MAX_STEP_NORM ?? 1),
    flMaxPending: Number(env.FL_MAX_PENDING ?? roundSize * 5),
    flMode,
    secaggMinClients,
    secaggPhaseSeconds: Number(env.SECAGG_PHASE_SECONDS ?? 300),
    secaggAuthorityKey,
    ohttpKey: ohttpSecret ? { keyId: ohttpKeyId, secretKey: ohttpSecret } : null,
    auditRounds: flMode === 'secure' ? auditRounds : 0,
    logKey,
    logWitnessKeys,
    auditNoiseRatio,
    ohttpRateLimitPerMinute: Number(env.OHTTP_RATE_LIMIT_PER_MINUTE ?? 20_000),
  };
}
