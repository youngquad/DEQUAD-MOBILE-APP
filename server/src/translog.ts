/**
 * Server side of the transparency log (src/core/transparency).
 *
 * The aggregation server appends what phones must trust: each released model,
 * each candidate sent to phones for a fairness audit, each signed round's slot
 * key, and its OHTTP key. Every append produces a new signed checkpoint;
 * witnesses fetch it, check it extends the last one they saw, and post a
 * cosignature back. Phones get inclusion proofs against the newest checkpoint
 * that enough witnesses have cosigned.
 *
 * Everything here is public by design: the log holds no student data, and
 * anyone should be able to audit it.
 */
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519.js';
import type { Hono, MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { bytesToHex, hexToBytes } from '../../src/core/secagg/crypto';
import { consistencyProof, inclusionProof, rootOf } from '../../src/core/transparency/merkle';
import {
  auditEntries,
  entryBytes,
  entryLeafHash,
  LOG_ORIGIN,
  signCheckpoint,
  verifyCosignature,
  type Checkpoint,
  type Cosignature,
  type CosignedCheckpoint,
  type LogEntry,
  type LogProof,
} from '../../src/core/transparency/log';

export interface TransparencyLog {
  publicKey: string;
  /** Append if not already present. Returns the entry's index. */
  append(entry: LogEntry): number;
  /** Inclusion proof against the newest checkpoint with the most cosignatures that covers the entry. */
  proof(entry: LogEntry): LogProof | null;
  latest(): CosignedCheckpoint;
  consistency(from: number, to: number): string[] | null;
  entries(start: number, end: number): LogEntry[];
  /** Record a witness's cosignature on a checkpoint this log issued. */
  addCosignature(size: number, cos: Cosignature): boolean;
  status(): { size: number; cosignedSize: number; witnesses: number; cosignatures: number; problems: string[] };
  close(): void;
}

export function openTransparencyLog(path: string, opts: { secretKey: string; witnesses: string[]; now: () => Date }): TransparencyLog {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS log_entries (idx INTEGER PRIMARY KEY, data TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS log_checkpoints (size INTEGER PRIMARY KEY, root TEXT NOT NULL, ts INTEGER NOT NULL, sig TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS log_cosignatures (size INTEGER NOT NULL, witness TEXT NOT NULL, sig TEXT NOT NULL, PRIMARY KEY (size, witness));
  `);
  const publicKey = bytesToHex(ed25519.getPublicKey(hexToBytes(opts.secretKey)));
  const q = {
    all: db.prepare('SELECT idx, data FROM log_entries ORDER BY idx'),
    byData: db.prepare('SELECT idx FROM log_entries WHERE data = ?'),
    insert: db.prepare('INSERT INTO log_entries (idx, data) VALUES (?, ?)'),
    checkpoint: db.prepare('SELECT * FROM log_checkpoints WHERE size = ?'),
    newest: db.prepare('SELECT * FROM log_checkpoints ORDER BY size DESC LIMIT 1'),
    insertCheckpoint: db.prepare('INSERT OR IGNORE INTO log_checkpoints (size, root, ts, sig) VALUES (?, ?, ?, ?)'),
    cosigs: db.prepare('SELECT witness, sig FROM log_cosignatures WHERE size = ?'),
    insertCosig: db.prepare('INSERT OR IGNORE INTO log_cosignatures (size, witness, sig) VALUES (?, ?, ?)'),
    // Newest checkpoint at or above `size` with the most cosignatures.
    bestFrom: db.prepare(
      `SELECT c.size AS size, COUNT(s.witness) AS n FROM log_checkpoints c LEFT JOIN log_cosignatures s ON s.size = c.size
        WHERE c.size >= ? GROUP BY c.size ORDER BY n DESC, c.size DESC LIMIT 1`,
    ),
  };

  const decoder = new TextDecoder();
  const rows = q.all.all() as { idx: number; data: string }[];
  const entries: LogEntry[] = rows.map((r) => JSON.parse(r.data));
  const hashes = entries.map(entryLeafHash);

  type Row = { size: number; root: string; ts: number; sig: string };
  const toCheckpoint = (r: Row): Checkpoint => ({ origin: LOG_ORIGIN, size: r.size, root: r.root, timestamp: r.ts, sig: r.sig });
  const cosignedAt = (size: number): CosignedCheckpoint => ({
    checkpoint: toCheckpoint(q.checkpoint.get(size) as Row),
    cosignatures: q.cosigs.all(size) as unknown as Cosignature[],
  });

  function issueCheckpoint() {
    const root = bytesToHex(rootOf(hashes));
    const cp = signCheckpoint(opts.secretKey, hashes.length, root, opts.now().getTime());
    q.insertCheckpoint.run(cp.size, cp.root, cp.timestamp, cp.sig);
  }
  if (!q.newest.get()) issueCheckpoint(); // the empty log's checkpoint

  const indexOf = (entry: LogEntry) => {
    const r = q.byData.get(decoder.decode(entryBytes(entry))) as { idx: number } | undefined;
    return r ? r.idx : -1;
  };

  return {
    publicKey,
    append(entry) {
      const existing = indexOf(entry);
      if (existing >= 0) return existing;
      const idx = hashes.length;
      q.insert.run(idx, decoder.decode(entryBytes(entry)));
      entries.push(JSON.parse(decoder.decode(entryBytes(entry))));
      hashes.push(entryLeafHash(entry));
      issueCheckpoint();
      return idx;
    },
    proof(entry) {
      const index = indexOf(entry);
      if (index < 0) return null;
      const best = q.bestFrom.get(index + 1) as { size: number } | undefined;
      if (!best) return null;
      const cc = cosignedAt(best.size);
      return { ...cc, index, proof: inclusionProof(hashes.slice(0, best.size), index).map(bytesToHex) };
    },
    latest() {
      return cosignedAt((q.newest.get() as Row).size);
    },
    consistency(from, to) {
      if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from < 1 || from > to || to > hashes.length) return null;
      return consistencyProof(hashes.slice(0, to), from).map(bytesToHex);
    },
    entries(start, end) {
      return entries.slice(Math.max(0, start), Math.min(end, entries.length));
    },
    addCosignature(size, cos) {
      if (!opts.witnesses.includes(cos?.witness)) return false;
      const row = q.checkpoint.get(size) as Row | undefined;
      if (!row || !verifyCosignature(cos, publicKey, toCheckpoint(row))) return false;
      q.insertCosig.run(size, cos.witness, cos.sig);
      return true;
    },
    status() {
      const newest = q.newest.get() as Row;
      const best = q.bestFrom.get(0) as { size: number; n: number };
      return {
        size: newest.size,
        cosignedSize: best.n > 0 ? best.size : 0,
        witnesses: opts.witnesses.length,
        cosignatures: (q.cosigs.all(newest.size) as unknown[]).length,
        problems: auditEntries(entries),
      };
    },
    close() {
      db.close();
    },
  };
}

/** Public, read-only endpoints (plus cosignature submission, which only listed witnesses can make count). */
export function mountTransparencyLog(app: Hono, log: TransparencyLog, rateLimit: MiddlewareHandler) {
  const int = (v: string | undefined) => (v !== undefined && /^\d{1,9}$/.test(v) ? Number(v) : NaN);
  app.use('/v1/log/*', rateLimit);
  app.get('/v1/log/checkpoint', (c) => {
    c.header('cache-control', 'no-store');
    return c.json({ logPk: log.publicKey, ...log.latest() });
  });
  app.get('/v1/log/entries', (c) => {
    const start = int(c.req.query('start'));
    const end = int(c.req.query('end'));
    if (!(start >= 0) || !(end > start) || end - start > 1000) return c.json({ error: 'give start < end, at most 1000 apart' }, 400);
    return c.json({ start, entries: log.entries(start, end) });
  });
  app.get('/v1/log/consistency', (c) => {
    const proof = log.consistency(int(c.req.query('from')), int(c.req.query('to')));
    return proof ? c.json({ proof }) : c.json({ error: 'no such sizes' }, 400);
  });
  app.post(
    '/v1/log/cosign',
    bodyLimit({ maxSize: 1024, onError: (c) => c.json({ error: 'payload too large' }, 413) }),
    async (c) => {
      const b = (await c.req.json().catch(() => null)) as { size?: unknown; witness?: unknown; sig?: unknown } | null;
      if (!b || typeof b.size !== 'number' || typeof b.witness !== 'string' || typeof b.sig !== 'string')
        return c.json({ error: 'body must be { size, witness, sig }' }, 422);
      return log.addCosignature(b.size, { witness: b.witness, sig: b.sig })
        ? c.json({ ok: true }, 201)
        : c.json({ error: 'not a valid cosignature from a listed witness' }, 403);
    },
  );
}
