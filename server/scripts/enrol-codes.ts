/**
 * Create one-time enrolment codes (the prototype's stand-in for SSO).
 *   ENROL_DB_PATH=./data/enrolment.db npx tsx scripts/enrol-codes.ts 30
 * Prints the codes once; only their hashes are stored. Give one to each consenting student.
 */
import { newCode, openCodeStore } from '../src/enrolment';

const n = Number(process.argv[2] ?? 10);
if (!Number.isInteger(n) || n < 1 || n > 10_000) throw new Error('usage: enrol-codes.ts <count 1–10000>');
const store = openCodeStore(process.env.ENROL_DB_PATH ?? './data/enrolment.db');
const codes = Array.from({ length: n }, newCode);
store.add(codes);
console.log(codes.join('\n'));
console.error(`${n} codes added; ${store.unusedCount()} unused in total.`);
store.close();
