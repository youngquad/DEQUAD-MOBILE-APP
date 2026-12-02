/**
 * Enrolment authority: certifies device signing keys for signed secure
 * aggregation (the malicious-server model).
 *
 * This MUST run separately from the aggregation server, with its own secret
 * key and its own database: if the aggregation server could mint
 * certificates, it could invent participants and the signatures would prove
 * nothing. In production put it behind university SSO so each student gets
 * one certificate per term. In this prototype a one-time enrolment code
 * stands in for the SSO login.
 *
 * It stores only which codes have been used: never the device key it
 * certified, so it can't later tell the aggregation server which student a
 * device key belongs to (unless it is modified to log them; see README).
 */
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import { ed25519 } from '@noble/curves/ed25519.js';
import { issueCertificate } from '../../src/core/secagg/identity';
import { rateLimiter, socketAddress } from './app';

export interface EnrolmentConfig {
  port: number;
  dbPath: string;
  /** Ed25519 secret key (hex). Keep it only on this service. */
  authoritySecretKey: string;
  /** How long a certificate lasts, e.g. one term. */
  certValidDays: number;
  rateLimitPerMinute: number;
  trustProxy: boolean;
  corsOrigins: string[];
}

export function loadEnrolmentConfig(env: NodeJS.ProcessEnv = process.env): EnrolmentConfig {
  const key = env.AUTHORITY_SECRET_KEY?.trim().toLowerCase() ?? '';
  if (!/^[0-9a-f]{64}$/.test(key)) throw new Error('AUTHORITY_SECRET_KEY must be a 32-byte hex Ed25519 secret key.');
  if (env.INGEST_KEYS || env.STAFF_KEYS || env.ADMIN_KEYS)
    throw new Error('The enrolment authority must not share configuration with the aggregation server.');
  return {
    port: Number(env.ENROL_PORT ?? 8788),
    dbPath: env.ENROL_DB_PATH ?? './data/enrolment.db',
    authoritySecretKey: key,
    certValidDays: Number(env.CERT_VALID_DAYS ?? 120),
    rateLimitPerMinute: Number(env.ENROL_RATE_LIMIT_PER_MINUTE ?? 10),
    trustProxy: env.TRUST_PROXY === 'true',
    corsOrigins: (env.CORS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
  };
}

export const authorityPublicKey = (secretKeyHex: string) =>
  Buffer.from(ed25519.getPublicKey(Buffer.from(secretKeyHex, 'hex'))).toString('hex');

// ---- One-time codes ---------------------------------------------------------

const ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ23456789'; // no 0/O, 1/I/L, U
/** 12 characters ≈ 59 bits: not guessable at 10 attempts a minute. */
export function newCode(): string {
  const bytes = randomBytes(12);
  const chars = Array.from(bytes, (b) => ALPHABET[b % ALPHABET.length]).join('');
  return chars.match(/.{4}/g)!.join('-');
}
const normalise = (code: string) => code.toUpperCase().replace(/[^A-Z0-9]/g, '');
const hashCode = (code: string) => createHash('sha256').update(normalise(code)).digest('hex');

export interface CodeStore {
  add(codes: string[]): void;
  /** Marks the code used. True only the first time a valid code is redeemed. */
  redeem(code: string): boolean;
  unusedCount(): number;
  close(): void;
}

export function openCodeStore(path: string): CodeStore {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS enrolment_codes (
      code_hash TEXT PRIMARY KEY,
      used      INTEGER NOT NULL DEFAULT 0
    );
  `);
  const insert = db.prepare('INSERT OR IGNORE INTO enrolment_codes (code_hash) VALUES (?)');
  const use = db.prepare('UPDATE enrolment_codes SET used = 1 WHERE code_hash = ? AND used = 0');
  const unused = db.prepare('SELECT COUNT(*) AS n FROM enrolment_codes WHERE used = 0');
  return {
    add(codes) {
      for (const c of codes) insert.run(hashCode(c));
    },
    redeem(code) {
      return Number(use.run(hashCode(code)).changes) === 1;
    },
    unusedCount() {
      return (unused.get() as { n: number }).n;
    },
    close() {
      db.close();
    },
  };
}

// ---- HTTP -------------------------------------------------------------------

export function createEnrolmentApp(deps: {
  config: EnrolmentConfig;
  codes: CodeStore;
  now?: () => Date;
  clientKey?: (c: Context) => string;
}) {
  const { config, codes } = deps;
  const now = deps.now ?? (() => new Date());
  const keyOf =
    deps.clientKey ??
    ((c: Context) => (config.trustProxy && c.req.header('x-forwarded-for')?.split(',')[0]?.trim()) || socketAddress(c));
  const allow = rateLimiter(config.rateLimitPerMinute);
  const publicKey = authorityPublicKey(config.authoritySecretKey);

  const app = new Hono();
  app.use(secureHeaders());
  if (config.corsOrigins.length)
    app.use(cors({ origin: config.corsOrigins, allowMethods: ['GET', 'POST'], allowHeaders: ['content-type'] }));

  app.get('/healthz', (c) => c.json({ ok: true }));
  app.get('/v1/authority', (c) => c.json({ publicKey }));

  app.post(
    '/v1/enrol',
    bodyLimit({ maxSize: 1024, onError: (c) => c.json({ error: 'payload too large' }, 413) }),
    async (c) => {
      if (!allow(keyOf(c), now().getTime())) return c.json({ error: 'rate limited' }, 429);
      let body: unknown;
      try {
        body = await c.req.json();
      } catch {
        return c.json({ error: 'invalid JSON' }, 400);
      }
      const b = body as { code?: unknown; devicePk?: unknown };
      if (
        typeof b !== 'object' ||
        b === null ||
        Object.keys(b).sort().join() !== 'code,devicePk' ||
        typeof b.code !== 'string' ||
        typeof b.devicePk !== 'string' ||
        !/^[0-9a-f]{64}$/.test(b.devicePk)
      )
        return c.json({ error: 'body must be exactly { code, devicePk }' }, 422);
      if (!codes.redeem(b.code)) return c.json({ error: 'this code is not valid or has already been used' }, 403);
      const notAfter = new Date(now().getTime() + config.certValidDays * 86_400_000).toISOString().slice(0, 10);
      return c.json({ cert: issueCertificate(config.authoritySecretKey, b.devicePk, notAfter) }, 201);
    },
  );
  app.notFound((c) => c.json({ error: 'not found' }, 404));
  return app;
}
