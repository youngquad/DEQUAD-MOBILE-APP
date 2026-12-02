/**
 * Standalone witness:
 *   WITNESS_KEY=… WITNESS_LOG_URL=https://… WITNESS_LOG_PK=… npm run witness
 * Keeps its state in WITNESS_STATE_PATH (default ./data/witness.json). A
 * rollback or fork is printed as an ALARM and the witness stops cosigning.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { witnessOnce, witnessPublicKey, type WitnessState } from './witness';

const env = process.env;
const secretKey = env.WITNESS_KEY?.trim().toLowerCase() ?? '';
const logPk = env.WITNESS_LOG_PK?.trim().toLowerCase() ?? '';
const logUrl = (env.WITNESS_LOG_URL ?? '').replace(/\/$/, '');
if (!/^[0-9a-f]{64}$/.test(secretKey) || !/^[0-9a-f]{64}$/.test(logPk) || !/^https?:\/\//.test(logUrl)) {
  console.error('Set WITNESS_KEY (32-byte hex Ed25519 secret), WITNESS_LOG_PK (the log’s public key) and WITNESS_LOG_URL.');
  process.exit(1);
}
if (env.LOG_KEY || env.AUTHORITY_SECRET_KEY || env.INGEST_KEYS)
  throw new Error('A witness must not share configuration with the log, the authority or the aggregation server.');
const statePath = env.WITNESS_STATE_PATH ?? './data/witness.json';
const interval = Number(env.WITNESS_INTERVAL_SECONDS ?? 30) * 1000;
let state: WitnessState | null = existsSync(statePath) ? JSON.parse(readFileSync(statePath, 'utf8')) : null;

console.log(`Witness ${witnessPublicKey(secretKey)} watching ${logUrl} every ${interval / 1000}s`);
const tick = async () => {
  const r = await witnessOnce({ logUrl, logPk, secretKey }, state);
  if (!r.ok && r.alarm) {
    console.error(`ALARM: ${r.error}. Not cosigning any further checkpoints; publish this.`);
    process.exit(2);
  }
  if (!r.ok) console.warn(r.error);
  if (r.state && JSON.stringify(r.state) !== JSON.stringify(state)) {
    state = r.state;
    mkdirSync(dirname(statePath), { recursive: true });
    writeFileSync(statePath, JSON.stringify(state));
  }
  if (r.ok && r.cosigned) console.log(`cosigned size ${r.state.size}`);
};
tick();
setInterval(tick, interval);
