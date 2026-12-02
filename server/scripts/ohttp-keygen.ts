/**
 * Make an OHTTP gateway key for the aggregation server.
 *   npm run ohttp:keygen -- ./secrets/ohttp.key [keyId]
 * Writes the secret (hex) to the file, mode 600, and prints the key config to pin in the app build
 * as EXPO_PUBLIC_OHTTP_KEYS.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { keyConfigHex } from '../src/gateway';

const [path, id = '1'] = process.argv.slice(2);
if (!path) {
  console.error('usage: npm run ohttp:keygen -- <secret-key-file> [keyId 0-255]');
  process.exit(1);
}
if (existsSync(path)) {
  console.error(`${path} already exists; refusing to overwrite it.`);
  process.exit(1);
}
const secretKey = randomBytes(32).toString('hex');
mkdirSync(dirname(path), { recursive: true });
writeFileSync(path, secretKey + '\n', { mode: 0o600 });
const keyId = Number(id);
console.log(`Secret key written to ${path} (mode 600). Start the server with OHTTP_KEY=$(cat ${path}) OHTTP_KEY_ID=${keyId}.`);
console.log(`Key config (EXPO_PUBLIC_OHTTP_KEYS): ${keyConfigHex({ keyId, secretKey })}`);
