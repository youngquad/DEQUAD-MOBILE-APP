/**
 * Serves the staff dashboard: three static files, read once at startup and
 * served from fixed routes (no filesystem path handling at request time).
 *
 * The page itself is public; it holds no data. Data comes from the staff API,
 * which needs a staff key the user types in. A strict CSP (no inline script or
 * style, same-origin connections only, no framing) limits the damage any
 * injection bug could do with that key.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Hono } from 'hono';

const dir = fileURLToPath(new URL('../public/dashboard/', import.meta.url));
const load = (f: string) => readFileSync(dir + f, 'utf8');

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src 'self'",
  "img-src 'self' data:",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

export function mountDashboard(app: Hono) {
  const files = {
    '/dashboard': { body: load('index.html'), type: 'text/html; charset=utf-8' },
    '/dashboard/app.js': { body: load('app.js'), type: 'text/javascript; charset=utf-8' },
    '/dashboard/styles.css': { body: load('styles.css'), type: 'text/css; charset=utf-8' },
  };
  for (const [path, f] of Object.entries(files)) {
    app.get(path, (c) => {
      c.header('content-type', f.type);
      c.header('content-security-policy', CSP);
      c.header('cache-control', 'no-store');
      c.header('referrer-policy', 'no-referrer');
      return c.body(f.body);
    });
  }
  app.get('/dashboard/', (c) => c.redirect('/dashboard'));
}
