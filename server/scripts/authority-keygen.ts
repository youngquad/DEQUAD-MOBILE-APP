/**
 * Create the enrolment authority's signing key.
 *   npx tsx scripts/authority-keygen.ts ./authority/authority.key
 * Keep the secret file ONLY on the enrolment authority's host. Give the public key to the aggregation
 * server (SECAGG_AUTHORITY_KEY) and build it into the app (EXPO_PUBLIC_SECAGG_AUTHORITY_KEY).
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { authorityPublicKey } from '../src/enrolment';

const path = process.argv[2];
if (!path) throw new Error('usage: authority-keygen.ts <secret-key-file>');
if (existsSync(path)) throw new Error(`${path} already exists; refusing to overwrite an authority key.`);
const secret = randomBytes(32).toString('hex');
mkdirSync(dirname(path), { recursive: true });
writeFileSync(path, `${secret}\n`, { mode: 0o600 });
console.log(`Secret key written to ${path} (mode 600). Start the authority with AUTHORITY_SECRET_KEY=$(cat ${path}).`);
console.log(`Public key: ${authorityPublicKey(secret)}`);
