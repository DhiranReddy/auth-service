// End-to-end flows against a real Postgres. Wipes it, so it only runs with TEST_DATABASE_URL:
//   TEST_DATABASE_URL=postgres://localhost:5432/auth_test npm test
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { createLocalJWKSet, jwtVerify } from 'jose';

const DB = process.env.TEST_DATABASE_URL;
if (!DB) { test('skipped: set TEST_DATABASE_URL', () => {}); }
else {
  Object.assign(process.env, {
    NODE_ENV: 'test', DATABASE_URL: DB, PUBLIC_URL: 'http://auth.test', ADMIN_API_KEY: 'admin-secret',
    GITHUB_CLIENT_ID: 'gh-id', CRON_SECRET: 'cron-secret', GITHUB_CLIENT_SECRET: 'gh-secret', RESEND_API_KEY: '',
    JWT_PRIVATE_KEY: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  });
  const { app } = await import('../src/app.ts');
  const { pool } = await import('../src/db.ts');
  const { sentEmails } = await import('../src/email.ts');

  const call = async (method: string, path: string, body?: object, headers: Record<string, string> = {}) => {
    const res = await app.request(path, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json, headers: res.headers };
  };
  const linkIn = (html: string) => html.match(/href="([^"]+)"/)![1].replace('http://auth.test', '');
  const ADMIN = { 'X-Admin-Key': 'admin-secret' };

  before(async () => {
    await pool.query('drop table if exists rate_limits, one_time_tokens, refresh_tokens, user_projects, identities, users, projects cascade');
    await pool.query(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  });
  after(() => pool.end());

  test('admin creates projects', async () => {
    assert.equal((await call('POST', '/admin/projects', { id: 'app-a', name: 'A' }, { 'X-Admin-Key': 'nope' })).status, 401);
    assert.equal((await call('POST', '/admin/projects', { id: 'app-a', name: 'App A', redirect_urls: ['http://a.test/cb'] }, ADMIN)).status, 201);
    assert.equal((await call('POST', '/admin/projects', { id: 'app-b', name: 'App B', redirect_urls: ['javascript:alert(1)'] }, ADMIN)).status, 400);
    assert.equal((await call('POST', '/admin/projects', { id: 'app-b', name: 'App B', redirect_urls: ['http://b.test/cb'] }, ADMIN)).status, 201);
    assert.equal((await call('POST', '/admin/projects', { id: 'app-b', name: 'Dup' }, ADMIN)).status, 409);
  });

  let session: any;
  test('signup, verify email, /me, token verifies against JWKS with project as audience', async () => {
    assert.equal((await call('POST', '/signup', { email: 'x@y.com', password: 'short', project_id: 'app-a' })).status, 400);
    assert.equal((await call('POST', '/signup', { email: 'x@y.com', password: 'longenough', project_id: 'nope' })).status, 404);

    const r = await call('POST', '/signup', { email: 'Dev@Example.com', password: 'hunter2hunter2', name: 'Dev', project_id: 'app-a' });
    assert.equal(r.status, 201);
    assert.equal(r.json.user.email, 'dev@example.com');
    assert.equal(r.json.user.email_verified, false);
    session = r.json;

    const jwks = createLocalJWKSet((await call('GET', '/.well-known/jwks.json')).json);
    const { payload } = await jwtVerify(session.access_token, jwks, { issuer: 'http://auth.test', audience: 'app-a' });
    assert.equal(payload.sub, session.user.id);
    await assert.rejects(jwtVerify(session.access_token, jwks, { audience: 'app-b' }));

    await new Promise((r) => setTimeout(r, 50)); // verification email is sent in the background
    const mail = sentEmails.find((m) => m.to === 'dev@example.com' && m.subject.includes('Verify'))!;
    assert.equal((await app.request(linkIn(mail.html))).status, 200);
    assert.equal((await app.request(linkIn(mail.html))).status, 400, 'link is single use');

    const me = await call('GET', '/me', undefined, { Authorization: `Bearer ${session.access_token}` });
    assert.equal(me.json.user.email_verified, true);
    assert.deepEqual(me.json.projects.map((p: any) => p.id), ['app-a']);
    assert.equal((await call('GET', '/me', undefined, { Authorization: 'Bearer garbage' })).status, 401);
  });

  test('login needs membership; signup with same credentials joins another project', async () => {
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'wrongwrong', project_id: 'app-a' })).status, 401);
    assert.equal((await call('POST', '/login', { email: 'ghost@example.com', password: 'wrongwrong', project_id: 'app-a' })).status, 401);
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-a' })).status, 200);
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-b' })).json.error, 'not_a_member');
    assert.equal((await call('POST', '/signup', { email: 'dev@example.com', password: 'notmypassword', project_id: 'app-b' })).status, 409);
    const joined = await call('POST', '/signup', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-b' });
    assert.equal(joined.status, 200);
    assert.equal(joined.json.project_id, 'app-b');
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-b' })).status, 200);
  });

  test('refresh rotates; a used refresh token is rejected; logout revokes', async () => {
    const r1 = await call('POST', '/token/refresh', { refresh_token: session.refresh_token });
    assert.equal(r1.status, 200);
    assert.notEqual(r1.json.refresh_token, session.refresh_token);
    assert.equal((await call('POST', '/token/refresh', { refresh_token: session.refresh_token })).status, 401);
    assert.equal((await call('POST', '/logout', { refresh_token: r1.json.refresh_token })).status, 204);
    assert.equal((await call('POST', '/token/refresh', { refresh_token: r1.json.refresh_token })).status, 401);
  });

  test('reusing a rotated token after the grace period ends all sessions', async () => {
    const s = (await call('POST', '/login', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-a' })).json;
    const rotated = (await call('POST', '/token/refresh', { refresh_token: s.refresh_token })).json;
    await pool.query(`update refresh_tokens set revoked_at = now() - interval '1 minute' where revoked_at is not null`);
    assert.equal((await call('POST', '/token/refresh', { refresh_token: s.refresh_token })).status, 401);
    assert.equal((await call('POST', '/token/refresh', { refresh_token: rotated.refresh_token })).status, 401, 'thief and victim both logged out');
  });

  test('forgot + reset password via the emailed form', async () => {
    const s = (await call('POST', '/login', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-a' })).json;
    assert.equal((await call('POST', '/password/forgot', { email: 'nobody@example.com', project_id: 'app-a' })).status, 202);
    assert.equal((await call('POST', '/password/forgot', { email: 'dev@example.com', project_id: 'app-a' })).status, 202);
    await new Promise((r) => setTimeout(r, 50));
    const link = linkIn(sentEmails.findLast((m) => m.subject.includes('Reset'))!.html);
    assert.equal((await app.request(link)).status, 200, 'form renders, token not consumed');
    const token = new URL(link, 'http://x').searchParams.get('token')!;
    const res = await app.request('/password/reset', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token, password: 'brand-new-pass' }),
    });
    assert.equal(res.status, 200);
    assert.match(await res.text(), /Password updated/);
    assert.equal((await call('POST', '/token/refresh', { refresh_token: s.refresh_token })).status, 401, 'old sessions revoked');
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'hunter2hunter2', project_id: 'app-a' })).status, 401);
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'brand-new-pass', project_id: 'app-a' })).status, 200);
  });

  test('change password', async () => {
    const s = (await call('POST', '/login', { email: 'dev@example.com', password: 'brand-new-pass', project_id: 'app-a' })).json;
    const auth = { Authorization: `Bearer ${s.access_token}` };
    assert.equal((await call('POST', '/password/change', { current_password: 'wrong', new_password: 'another-pass' }, auth)).status, 401);
    assert.equal((await call('POST', '/password/change', { current_password: 'brand-new-pass', new_password: 'another-pass' }, auth)).status, 200);
    assert.equal((await call('POST', '/login', { email: 'dev@example.com', password: 'another-pass', project_id: 'app-a' })).status, 200);
  });

  test('rate limits are shared through Postgres and reset after the window', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await call('POST', '/password/forgot', { email: 'rl@example.com', project_id: 'app-a' })).status);
    assert.ok(statuses.includes(429), `expected a 429, got ${statuses}`);
    await pool.query(`update rate_limits set reset_at = now() - interval '1 second'`);
    assert.equal((await call('POST', '/password/forgot', { email: 'rl@example.com', project_id: 'app-a' })).status, 202);
  });

  test('cron cleanup needs the secret', async () => {
    assert.equal((await call('GET', '/cron/cleanup')).status, 401);
    assert.equal((await call('GET', '/cron/cleanup', undefined, { Authorization: 'Bearer cron-secret' })).status, 200);
  });

  test('github oauth: redirect_uri allowlist, nonce cookie, code exchange, account takeover guard', async () => {
    // Attacker pre-registers the victim's email with a password, never verifies it.
    await call('POST', '/signup', { email: 'victim@example.com', password: 'attacker-pass', project_id: 'app-a' });

    assert.equal((await app.request('/oauth/github?project_id=app-a&redirect_uri=http://evil.test/cb')).status, 400);
    assert.equal((await app.request('/oauth/google?project_id=app-a&redirect_uri=http://a.test/cb')).status, 501);

    const start = await app.request('/oauth/github?project_id=app-a&redirect_uri=http://a.test/cb');
    assert.equal(start.status, 302);
    const state = new URL(start.headers.get('location')!).searchParams.get('state')!;
    const cookie = start.headers.get('set-cookie')!.split(';')[0];

    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string) => {
      const body = url.includes('access_token') ? { access_token: 'gho_x' }
        : url.endsWith('/user') ? { id: 42, login: 'victim', name: 'Victim', avatar_url: 'http://img' }
        : [{ email: 'Victim@Example.com', primary: true, verified: true }];
      return new Response(JSON.stringify(body), { status: 200 });
    }) as typeof fetch;
    try {
      assert.equal((await app.request(`/oauth/github/callback?code=abc&state=${state}`)).status, 400, 'no nonce cookie -> rejected');
      const cb = await app.request(`/oauth/github/callback?code=abc&state=${state}`, { headers: { Cookie: cookie } });
      assert.equal(cb.status, 302);
      const back = new URL(cb.headers.get('location')!);
      assert.equal(back.origin + back.pathname, 'http://a.test/cb');
      const code = back.searchParams.get('code')!;

      assert.equal((await call('POST', '/token/exchange', { code, project_id: 'app-b' })).status, 400);
      const ex = await call('POST', '/token/exchange', { code });
      assert.equal(ex.status, 400, 'a failed exchange still burns the code');
    } finally { globalThis.fetch = realFetch; }

    // Fresh flow, exchanged properly.
    globalThis.fetch = (async (url: string) => new Response(JSON.stringify(
      url.includes('access_token') ? { access_token: 'gho_x' } : url.endsWith('/user') ? { id: 42, login: 'victim', name: 'Victim' }
        : [{ email: 'victim@example.com', primary: true, verified: true }]), { status: 200 })) as typeof fetch;
    try {
      // Two sign-ins started in different tabs: finishing the first must still work.
      const s2 = await app.request('/oauth/github?project_id=app-a&redirect_uri=http://a.test/cb');
      const other = await app.request('/oauth/github?project_id=app-a&redirect_uri=http://a.test/cb');
      const st2 = new URL(s2.headers.get('location')!).searchParams.get('state')!;
      // Like a browser: a cookie set again under the same name replaces the earlier one.
      const jar = [...new Map([s2, other].map((r) => r.headers.get('set-cookie')!.split(';')[0].split('=') as [string, string])).entries()]
        .map(([k, v]) => `${k}=${v}`).join('; ');
      const cb2 = await app.request(`/oauth/github/callback?code=abc&state=${st2}`, { headers: { Cookie: jar } });
      assert.equal(cb2.status, 302, 'concurrent flow did not clobber the first one');
      const code2 = new URL(cb2.headers.get('location')!).searchParams.get('code')!;
      const ex2 = await call('POST', '/token/exchange', { code: code2, project_id: 'app-a' });
      assert.equal(ex2.status, 200);
      assert.equal(ex2.json.user.email, 'victim@example.com');
      assert.equal(ex2.json.user.email_verified, true);
    } finally { globalThis.fetch = realFetch; }

    assert.equal((await call('POST', '/login', { email: 'victim@example.com', password: 'attacker-pass', project_id: 'app-a' })).status, 401,
      'pre-registered password was dropped when GitHub proved email ownership');
    const users = (await call('GET', '/admin/projects/app-a/users', undefined, ADMIN)).json;
    assert.deepEqual(users.find((u: any) => u.email === 'victim@example.com').providers, ['github']);
  });
}
