/**
 * Make an Ed25519 key for the transparency log (LOG_KEY) or for a witness (WITNESS_KEY).
 *   npm run log:keygen -- ./secrets/log.key
 * Writes the secret (hex) to the file, mode 600, and prints the public key to pin in the app build
 * (EXPO_PUBLIC_LOG_KEY for the log, EXPO_PUBLIC_LOG_WITNESSES for witnesses) and in LOG_WITNESS_KEYS.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { witnessPublicKey } from '../src/witness';

const [path] = process.argv.slice(2);
if (!path) {
  console.error('usage: npm run log:keygen -- <secret-key-file>');
  process.exit(1);
}
if (existsSync(path)) {
  console.error(`${path} already exists; refusing to overwrite it.`);
  process.exit(1);
}
const secretKey = randomBytes(32).toString('hex');
mkdirSync(dirname(path), { recursive: true });
writeFileSync(path, secretKey + '\n', { mode: 0o600 });
console.log(`Secret key written to ${path} (mode 600).`);
console.log(`Public key: ${witnessPublicKey(secretKey)}`);
