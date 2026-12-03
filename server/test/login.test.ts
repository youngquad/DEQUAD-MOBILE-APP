import { randomBytes as nodeRandom } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createEnrolmentApp, loadEnrolmentConfig, openCodeStore, authorityPublicKey } from '../src/enrolment';
import { isStudentEmail } from '../src/studentLogin';
import { signingKeyPair, verifyCertificate } from '../../src/core/secagg/identity';

const SECRET = nodeRandom(32).toString('hex');
const rb = (n: number) => new Uint8Array(nodeRandom(n));

function service(env: Record<string, string> = {}) {
  let clock = Date.UTC(2026, 11, 3, 12);
  const config = {
    ...loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: SECRET, STUDENT_EMAIL_DOMAINS: 'uni.ac.uk', MAIL_PROVIDER: 'log', ...env }),
    dbPath: ':memory:',
  };
  const sent: { to: string; code: string }[] = [];
  let mailOk = true;
  const app = createEnrolmentApp({
    config,
    codes: openCodeStore(':memory:'),
    now: () => new Date(clock),
    clientKey: () => 'c',
    mailer: async (to, subject) => {
      sent.push({ to, code: /(\d{6})/.exec(subject)![1] });
      return mailOk;
    },
  });
  const post = async (path: string, body: unknown) => {
    const r = await app.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, body: (await r.json()) as any };
  };
  return { app, post, sent, tick: (ms: number) => (clock += ms), failMail: () => (mailOk = false), now: () => new Date(clock) };
}
const device = () => signingKeyPair(rb).publicKey;

describe('student sign-in with a university email code', () => {
  it('accepts only university addresses (and their subdomains)', () => {
    const d = ['uni.ac.uk'];
    expect(isStudentEmail('ada@uni.ac.uk', d)).toBe(true);
    expect(isStudentEmail('ada@student.uni.ac.uk', d)).toBe(true);
    expect(isStudentEmail('ada@gmail.com', d)).toBe(false);
    expect(isStudentEmail('ada@evil-uni.ac.uk', d)).toBe(false);
    expect(isStudentEmail('ada@uni.ac.uk.evil.com', d)).toBe(false);
  });

  it('emails a code, and the right code certifies this phone', async () => {
    const s = service();
    expect((await s.post('/v1/login/start', { email: 'someone@gmail.com' })).status).toBe(422);
    expect((await s.post('/v1/login/start', { email: '  Ada@Uni.ac.uk ' })).status).toBe(202);
    expect(s.sent).toEqual([{ to: 'ada@uni.ac.uk', code: expect.stringMatching(/^\d{6}$/) }]);
    const pk = device();
    const r = await s.post('/v1/login/verify', { email: 'ada@uni.ac.uk', code: s.sent[0].code, devicePk: pk });
    expect(r.status).toBe(201);
    expect(verifyCertificate(r.body.cert, authorityPublicKey(SECRET), s.now())).toBe(true);
    expect(r.body.cert.devicePk).toBe(pk);
    // A code works once.
    expect((await s.post('/v1/login/verify', { email: 'ada@uni.ac.uk', code: s.sent[0].code, devicePk: device() })).status).toBe(410);
  });

  it('refuses wrong, expired and brute-forced codes', async () => {
    const s = service();
    await s.post('/v1/login/start', { email: 'bo@uni.ac.uk' });
    const right = s.sent[0].code;
    const wrong = right === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) expect((await s.post('/v1/login/verify', { email: 'bo@uni.ac.uk', code: wrong, devicePk: device() })).status).toBe(403);
    // After five wrong tries even the right code is refused.
    expect((await s.post('/v1/login/verify', { email: 'bo@uni.ac.uk', code: right, devicePk: device() })).status).toBe(429);
    await s.post('/v1/login/start', { email: 'bo@uni.ac.uk' });
    s.tick(11 * 60_000);
    expect((await s.post('/v1/login/verify', { email: 'bo@uni.ac.uk', code: s.sent[1].code, devicePk: device() })).status).toBe(410);
  });

  it('limits codes per hour and phones per student', async () => {
    const s = service({ MAX_DEVICES_PER_STUDENT: '2' });
    for (let i = 0; i < 2; i++) {
      await s.post('/v1/login/start', { email: 'cy@uni.ac.uk' });
      expect((await s.post('/v1/login/verify', { email: 'cy@uni.ac.uk', code: s.sent.at(-1)!.code, devicePk: device() })).status).toBe(201);
    }
    await s.post('/v1/login/start', { email: 'cy@uni.ac.uk' });
    const third = await s.post('/v1/login/verify', { email: 'cy@uni.ac.uk', code: s.sent.at(-1)!.code, devicePk: device() });
    expect(third).toMatchObject({ status: 403, body: { error: expect.stringMatching(/too many phones/) } });
    for (let i = 0; i < 2; i++) await s.post('/v1/login/start', { email: 'cy@uni.ac.uk' });
    expect((await s.post('/v1/login/start', { email: 'cy@uni.ac.uk' })).status).toBe(429);
  });

  it('has an optional fixed demo account for app review, and reports mail failures', async () => {
    const s = service({ LOGIN_DEMO_ACCOUNT: 'review@uni.ac.uk:246810' });
    expect((await s.post('/v1/login/start', { email: 'review@uni.ac.uk' })).status).toBe(202);
    expect(s.sent).toEqual([]);
    expect((await s.post('/v1/login/verify', { email: 'review@uni.ac.uk', code: '246810', devicePk: device() })).status).toBe(201);
    s.failMail();
    expect((await s.post('/v1/login/start', { email: 'di@uni.ac.uk' })).status).toBe(503);
    expect((await (await s.app.request('/v1/login')).json())).toEqual({ enabled: true, domains: ['uni.ac.uk'] });
  });

  it('is off without STUDENT_EMAIL_DOMAINS, and never prints codes in production', () => {
    expect(loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: SECRET }).login).toBeNull();
    expect(() => loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: SECRET, STUDENT_EMAIL_DOMAINS: 'uni.ac.uk', NODE_ENV: 'production' })).toThrow(/production/);
    expect(() => loadEnrolmentConfig({ AUTHORITY_SECRET_KEY: SECRET, STUDENT_EMAIL_DOMAINS: 'uni.ac.uk', MAIL_PROVIDER: 'resend' })).toThrow(/RESEND_API_KEY/);
  });
});
