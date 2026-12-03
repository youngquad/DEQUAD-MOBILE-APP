/**
 * Student sign-in for the enrolment authority: university email + one-time code.
 *
 *   POST /v1/login/start   { email }                    → emails a 6-digit code (valid 10 minutes)
 *   POST /v1/login/verify  { email, code, devicePk }    → device certificate, as /v1/enrol issues
 *
 * Only addresses at the university's own domains (STUDENT_EMAIL_DOMAINS) can
 * sign in, so only people with a university mailbox get in. Signing in also
 * certifies the phone's signing key, which is what lets it collect anonymous
 * round credentials afterwards.
 *
 * Privacy: the authority already knows who students are; that is its job.
 * It stores no email addresses: pending codes and the per-student device
 * count are keyed by an HMAC of the address under the authority's secret, and
 * pending codes are deleted once used or expired. It never stores the device
 * key it certifies, and the aggregation server never sees any of this.
 */
import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import type { Hono, MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { issueCertificate } from '../../src/core/secagg/identity';

export const CODE_TTL_MS = 10 * 60_000;
export const MAX_ATTEMPTS = 5;
export const MAX_CODES_PER_HOUR = 5;

export interface LoginConfig {
  /** e.g. ['uni.ac.uk']; subdomains such as student.uni.ac.uk are accepted too. */
  domains: string[];
  mail: { provider: 'resend'; apiKey: string; from: string } | { provider: 'log' };
  /** One fixed address and code that always works (for App Store review). Null = none. */
  demo: { email: string; code: string } | null;
  /** Certificates per student per certificate lifetime (e.g. a phone and a replacement). */
  maxDevices: number;
}

const list = (v: string | undefined) =>
  (v ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

export function loadLoginConfig(env: NodeJS.ProcessEnv): LoginConfig | null {
  const domains = list(env.STUDENT_EMAIL_DOMAINS).map((d) => d.replace(/^@/, ''));
  if (domains.length === 0) return null;
  if (!domains.every((d) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d))) throw new Error('STUDENT_EMAIL_DOMAINS must be domain names, e.g. uni.ac.uk');
  const provider = env.MAIL_PROVIDER ?? (env.RESEND_API_KEY ? 'resend' : 'log');
  let mail: LoginConfig['mail'];
  if (provider === 'resend') {
    if (!env.RESEND_API_KEY || !env.MAIL_FROM) throw new Error('MAIL_PROVIDER=resend needs RESEND_API_KEY and MAIL_FROM.');
    mail = { provider, apiKey: env.RESEND_API_KEY, from: env.MAIL_FROM };
  } else if (provider === 'log') {
    if (env.NODE_ENV === 'production') throw new Error('MAIL_PROVIDER=log prints sign-in codes to the console; not allowed in production.');
    mail = { provider };
  } else throw new Error("MAIL_PROVIDER must be 'resend' or 'log'.");
  let demo: LoginConfig['demo'] = null;
  if (env.LOGIN_DEMO_ACCOUNT) {
    const [email, code] = env.LOGIN_DEMO_ACCOUNT.split(':').map((s) => s.trim());
    if (!email?.includes('@') || !/^\d{6}$/.test(code ?? '')) throw new Error('LOGIN_DEMO_ACCOUNT must look like reviewer@uni.ac.uk:123456');
    demo = { email: email.toLowerCase(), code };
  }
  return { domains, mail, demo, maxDevices: Number(env.MAX_DEVICES_PER_STUDENT ?? 3) };
}

export const normaliseEmail = (e: string) => e.trim().toLowerCase();
export function isStudentEmail(email: string, domains: string[]) {
  const m = /^[a-z0-9._%+-]+@([a-z0-9-]+(\.[a-z0-9-]+)+)$/.exec(email);
  return !!m && domains.some((d) => m[1] === d || m[1].endsWith(`.${d}`));
}

export type Mailer = (to: string, subject: string, text: string) => Promise<boolean>;

export function mailerFor(cfg: LoginConfig['mail'], f: typeof fetch = fetch): Mailer {
  if (cfg.provider === 'log')
    return async (to, _subject, text) => {
      console.log(`[dev mail] to ${to}: ${text}`);
      return true;
    };
  return async (to, subject, text) => {
    try {
      const r = await f('https://api.resend.com/emails', {
        method: 'POST',
        headers: { authorization: `Bearer ${cfg.apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ from: cfg.from, to: [to], subject, text }),
      });
      return r.ok;
    } catch {
      return false;
    }
  };
}

export function mountStudentLogin(
  app: Hono,
  o: {
    config: LoginConfig;
    dbPath: string;
    authoritySecretKey: string;
    certValidDays: number;
    mailer: Mailer;
    now: () => Date;
    rateLimit: MiddlewareHandler;
  },
) {
  const db = new DatabaseSync(o.dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS login_codes (
      email_mac TEXT NOT NULL, code_mac TEXT NOT NULL, created INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      used INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS login_codes_email ON login_codes (email_mac);
    CREATE TABLE IF NOT EXISTS student_devices (email_mac TEXT NOT NULL, issued INTEGER NOT NULL);
  `);
  const mac = (s: string) => createHmac('sha256', Buffer.from(o.authoritySecretKey, 'hex')).update(`dequad-login|${s}`).digest('hex');
  const q = {
    expire: db.prepare('DELETE FROM login_codes WHERE created < ?'),
    recent: db.prepare('SELECT COUNT(*) AS n FROM login_codes WHERE email_mac = ? AND created >= ?'),
    insert: db.prepare('INSERT INTO login_codes (email_mac, code_mac, created) VALUES (?, ?, ?)'),
    latest: db.prepare('SELECT rowid AS id, code_mac, attempts FROM login_codes WHERE email_mac = ? AND created >= ? AND used = 0 ORDER BY created DESC LIMIT 1'),
    attempt: db.prepare('UPDATE login_codes SET attempts = attempts + 1 WHERE rowid = ?'),
    // Kept (not deleted) until they expire, so they still count towards the hourly limit.
    consume: db.prepare('UPDATE login_codes SET used = 1 WHERE email_mac = ?'),
    devices: db.prepare('SELECT COUNT(*) AS n FROM student_devices WHERE email_mac = ? AND issued >= ?'),
    addDevice: db.prepare('INSERT INTO student_devices (email_mac, issued) VALUES (?, ?)'),
  };
  const limit = bodyLimit({ maxSize: 1024, onError: (c) => c.json({ error: 'payload too large' }, 413) });
  const body = async (c: { req: { json: () => Promise<unknown> } }) => (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
  const notStudent = `Use your university email address (${o.config.domains.map((d) => `@${d}`).join(' or ')}).`;

  app.post('/v1/login/start', limit, o.rateLimit, async (c) => {
    const b = await body(c);
    const email = typeof b?.email === 'string' ? normaliseEmail(b.email) : '';
    if (!isStudentEmail(email, o.config.domains)) return c.json({ error: notStudent }, 422);
    const t = o.now().getTime();
    q.expire.run(t - 60 * 60_000);
    const em = mac(email);
    if (o.config.demo?.email === email) return c.json({ sent: true, expiresInSeconds: CODE_TTL_MS / 1000 }, 202);
    if ((q.recent.get(em, t - 60 * 60_000) as { n: number }).n >= MAX_CODES_PER_HOUR)
      return c.json({ error: 'Too many codes requested. Please wait an hour and try again.' }, 429);
    const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
    q.insert.run(em, mac(`${email}|${code}`), t);
    const sent = await o.mailer(
      email,
      `Your DEQUAD sign-in code: ${code}`,
      `Your DEQUAD sign-in code is ${code}.\n\nIt expires in 10 minutes. If you didn't ask for it, you can ignore this email.`,
    );
    if (!sent) return c.json({ error: 'We couldn’t send the email just now. Please try again shortly.' }, 503);
    return c.json({ sent: true, expiresInSeconds: CODE_TTL_MS / 1000 }, 202);
  });

  app.post('/v1/login/verify', limit, o.rateLimit, async (c) => {
    const b = await body(c);
    const email = typeof b?.email === 'string' ? normaliseEmail(b.email) : '';
    const code = typeof b?.code === 'string' ? b.code.replace(/\s/g, '') : '';
    const devicePk = b?.devicePk;
    if (!isStudentEmail(email, o.config.domains)) return c.json({ error: notStudent }, 422);
    if (!/^\d{6}$/.test(code) || typeof devicePk !== 'string' || !/^[0-9a-f]{64}$/.test(devicePk))
      return c.json({ error: 'body must be { email, code (6 digits), devicePk }' }, 422);
    const t = o.now().getTime();
    const em = mac(email);
    const demo = o.config.demo;
    let ok = false;
    if (demo && demo.email === email) ok = code === demo.code;
    else {
      const row = q.latest.get(em, t - CODE_TTL_MS) as { id: number; code_mac: string; attempts: number } | undefined;
      if (!row) return c.json({ error: 'That code has expired. Ask for a new one.' }, 410);
      if (row.attempts >= MAX_ATTEMPTS) return c.json({ error: 'Too many wrong codes. Ask for a new one.' }, 429);
      q.attempt.run(row.id);
      ok = timingSafeEqual(Buffer.from(row.code_mac, 'hex'), Buffer.from(mac(`${email}|${code}`), 'hex'));
    }
    if (!ok) return c.json({ error: 'That code isn’t right. Check the email and try again.' }, 403);
    const since = t - o.certValidDays * 86_400_000;
    if (!(demo && demo.email === email) && (q.devices.get(em, since) as { n: number }).n >= o.config.maxDevices)
      return c.json({ error: 'This account has signed in on too many phones. Please contact student support.' }, 403);
    q.consume.run(em);
    q.addDevice.run(em, t);
    const notAfter = new Date(t + o.certValidDays * 86_400_000).toISOString().slice(0, 10);
    return c.json({ cert: issueCertificate(o.authoritySecretKey, devicePk, notAfter) }, 201);
  });

  return { close: () => db.close() };
}
