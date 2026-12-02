import { serve } from '@hono/node-server';
import { createRelayApp, loadRelayConfig } from './relay';

const config = loadRelayConfig();
const app = createRelayApp({ config });
serve({ fetch: app.fetch, port: config.port }, (info) => {
  console.log(`DEQUAD OHTTP relay listening on :${info.port}, forwarding to ${new URL(config.gatewayUrl).origin}`);
});
