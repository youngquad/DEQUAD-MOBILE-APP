import { serve } from '@hono/node-server';
import { createApp } from './app';
import { loadConfig } from './config';
import { openStore } from './db';
import { openModelStore } from './modelStore';
import { openSecAgg } from './secagg';
import { openTransparencyLog } from './translog';

const config = loadConfig();
const store = openStore(config.dbPath);
const models = openModelStore(config.dbPath);
const secagg = openSecAgg(config.dbPath, { config, models, now: () => new Date() });
const now = () => new Date();
const log = config.logKey ? openTransparencyLog(config.dbPath, { secretKey: config.logKey, witnesses: config.logWitnessKeys, now }) : undefined;
const app = createApp({ config, store, models, secagg, log, now });

const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
  console.log(`DEQUAD server listening on :${info.port} (federated learning: ${config.flMode}${config.flMode === 'secure' && config.secaggAuthorityKey ? ', signed' : ''} aggregation${log ? `, transparency log ${log.publicKey}` : ''})`);
});

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => {
    server.close(() => {
      store.close();
      models.close();
      secagg.close();
      log?.close();
      process.exit(0);
    });
  });
}
