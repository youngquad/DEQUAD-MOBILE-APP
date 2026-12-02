import { serve } from '@hono/node-server';
import { createApp } from './app';
import { loadConfig } from './config';
import { openStore } from './db';
import { openModelStore } from './modelStore';

const config = loadConfig();
const store = openStore(config.dbPath);
const models = openModelStore(config.dbPath);
const app = createApp({ config, store, models });

const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
  console.log(`DEQUAD trigger server listening on :${info.port}`);
});

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => {
    server.close(() => {
      store.close();
      models.close();
      process.exit(0);
    });
  });
}
