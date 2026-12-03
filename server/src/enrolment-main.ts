import { serve } from '@hono/node-server';
import { authorityPublicKey, createEnrolmentApp, loadEnrolmentConfig, openCodeStore } from './enrolment';

const config = loadEnrolmentConfig();
const codes = openCodeStore(config.dbPath);
const app = createEnrolmentApp({ config, codes });
const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
  console.log(`DEQUAD enrolment authority listening on :${info.port}`);
  console.log(`Authority public key: ${authorityPublicKey(config.authoritySecretKey)} (${codes.unusedCount()} unused codes)`);
  if (config.login)
    console.log(`Student sign-in: ${config.login.domains.map((d) => `@${d}`).join(', ')} (codes sent by ${config.login.mail.provider})`);
  else console.log('Student sign-in is off: set STUDENT_EMAIL_DOMAINS to turn it on.');
});
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => server.close(() => (codes.close(), process.exit(0))));
