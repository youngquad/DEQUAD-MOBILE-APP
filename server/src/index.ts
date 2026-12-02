import { serve } from '@hono/node-server';
import { createApp } from './app';
import { loadConfig } from './config';
import { openStore } from './db';
import { openModelStore } from './modelStore';
import { openSecAgg } from './secagg';

const config = loadConfig();
const store = openStore(config.dbPath);
const models = openModelStore(config.dbPath);
const secagg = openSecAgg(config.dbPath, { config, models, now: () => new Date() });
const app = createApp({ config, store, models, secagg });

const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
  console.log(`DEQUAD server listening on :${info.port} (federated learning: ${config.flMode}${config.flMode === 'secure' && config.secaggAuthorityKey ? ', signed' : ''} aggregation)`);
});

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => {
    server.close(() => {
      store.close();
      models.close();
      secagg.close();
      process.exit(0);
    });
  });
}
