import { Hono, type Context } from 'hono';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import { bodyLimit } from 'hono/body-limit';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import { timingSafeEqual } from 'node:crypto';
import { pool, query, one, type User, type Project } from './db.ts';
import {
  hashPassword, verifyPassword, DUMMY_HASH, randomToken, sha256, jwks,
  signAccessToken, verifyAccessToken, signState, verifyState, ACCESS_TTL_SEC, REFRESH_TTL_SEC,
} from './crypto.ts';
import { sendEmail, verifyEmailHtml, resetEmailHtml, esc } from './email.ts';
import { authorizeUrl, fetchProfile, isConfigured, type Provider } from './oauth.ts';
import { openapi, docsHtml } from './openapi.ts';

const PUBLIC_URL = process.env.PUBLIC_URL ?? 'http://localhost:4000';

type Env = { Variables: { user: User; projectId: string } };
export const app = new Hono<Env>();

// ---------- plumbing ----------

class ApiError extends Error {
  status: 400 | 401 | 403 | 404 | 409 | 429 | 501;
  code: string;
  constructor(status: ApiError['status'], code: string, message: string) { super(message); this.status = status; this.code = code; }
}
const fail = (status: ApiError['status'], code: string, message: string): never => { throw new ApiError(status, code, message); };

app.onError((err, c) => {
  if (err instanceof ApiError) return c.json({ error: err.code, message: err.message }, err.status);
  console.error(err);
  return c.json({ error: 'internal_error', message: 'Something went wrong' }, 500);
});

app.use(secureHeaders());
app.use(bodyLimit({ maxSize: 16 * 1024 }));
// Bearer tokens only, no cookies on API routes, so allowing any origin is safe.
app.use(cors({ origin: '*', allowHeaders: ['Content-Type', 'Authorization', 'X-Admin-Key'], allowMethods: ['GET', 'POST', 'PATCH', 'DELETE'] }));

async function body(c: Context): Promise<Record<string, unknown>> {
  const type = c.req.header('content-type') ?? '';
  if (type.includes('application/x-www-form-urlencoded')) return Object.fromEntries(new URLSearchParams(await c.req.text()));
  try {
    const b = await c.req.json();
    return b && typeof b === 'object' ? (b as Record<string, unknown>) : {};
  } catch { return {}; }
}

function str(b: Record<string, unknown>, key: string, opts: { min?: number; max?: number; optional?: boolean } = {}) {
  const v = b[key];
  if (v === undefined || v === null || v === '') {
    if (opts.optional) return undefined;
    return fail(400, 'invalid_request', `${key} is required`);
  }
  if (typeof v !== 'string') return fail(400, 'invalid_request', `${key} must be a string`);
  if (opts.min && v.length < opts.min) return fail(400, 'invalid_request', `${key} must be at least ${opts.min} characters`);
  if (v.length > (opts.max ?? 1000)) return fail(400, 'invalid_request', `${key} must be at most ${opts.max ?? 1000} characters`);
  return v;
}

const emailOf = (b: Record<string, unknown>) => {
  const e = str(b, 'email', { max: 254 })!.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) fail(400, 'invalid_email', 'email is not valid');
  return e;
};
const passwordOf = (b: Record<string, unknown>, key = 'password') => str(b, key, { min: 8, max: 128 })!;

async function projectOf(id: unknown) {
  if (typeof id !== 'string' || !id) return fail(400, 'invalid_request', 'project_id is required');
  return (await one<Project>('select * from projects where id = $1', [id])) ?? fail(404, 'unknown_project', `No project "${id}"`);
}

// Counters live in Postgres so limits hold across serverless instances. One upsert per check.
async function rateLimit(c: Context, bucket: string, limit: number, windowSec: number) {
  const ip = (process.env.TRUST_PROXY ? c.req.header('x-forwarded-for')?.split(',')[0].trim() : undefined)
    ?? (c.env as any)?.incoming?.socket?.remoteAddress ?? 'local';
  const row = await one<{ hits: number }>(
    `insert into rate_limits (key, hits, reset_at) values ($1, 1, now() + make_interval(secs => $2))
     on conflict (key) do update set
       hits = case when rate_limits.reset_at < now() then 1 else rate_limits.hits + 1 end,
       reset_at = case when rate_limits.reset_at < now() then excluded.reset_at else rate_limits.reset_at end
     returning hits`, [`${bucket}:${ip}`, windowSec]);
  if (row!.hits > limit) fail(429, 'rate_limited', 'Too many requests, try again later');
}

// Deletes expired rows. Runs daily via Vercel Cron (vercel.json) or hourly from src/serve.ts.
export const cleanup = () => Promise.all([
  query('delete from one_time_tokens where expires_at < now()'),
  query(`delete from refresh_tokens where expires_at < now() - interval '7 days' or revoked_at < now() - interval '7 days'`),
  query('delete from rate_limits where reset_at < now()'),
]);

const publicUser = (u: User) => ({ id: u.id, email: u.email, email_verified: u.email_verified, name: u.name, avatar_url: u.avatar_url });

async function issueTokens(user: User, projectId: string) {
  const refresh = randomToken();
  await query(`insert into refresh_tokens (token_hash, user_id, project_id, expires_at) values ($1, $2, $3, now() + make_interval(secs => $4))`,
    [sha256(refresh), user.id, projectId, REFRESH_TTL_SEC]);
  const access = await signAccessToken({ sub: user.id, aud: projectId, email: user.email, email_verified: user.email_verified, name: user.name });
  return { access_token: access, token_type: 'Bearer', expires_in: ACCESS_TTL_SEC, refresh_token: refresh, project_id: projectId, user: publicUser(user) };
}

async function createOneTime(purpose: 'verify_email' | 'reset_password' | 'oauth_code', userId: string, projectId: string | null, ttlSec: number) {
  const token = randomToken();
  await query(`insert into one_time_tokens (token_hash, purpose, user_id, project_id, expires_at) values ($1, $2, $3, $4, now() + make_interval(secs => $5))`,
    [sha256(token), purpose, userId, projectId, ttlSec]);
  return token;
}

// Deleting is what makes it single-use, even under concurrent requests.
const consumeOneTime = (purpose: string, token: unknown) => typeof token !== 'string' ? Promise.resolve(undefined) :
  one<{ user_id: string; project_id: string | null }>(
    `delete from one_time_tokens where token_hash = $1 and purpose = $2 and expires_at > now() returning user_id, project_id`, [sha256(token), purpose]);

const joinProject = (userId: string, projectId: string) =>
  query('insert into user_projects (user_id, project_id) values ($1, $2) on conflict do nothing', [userId, projectId]);

async function sendVerification(user: User, project: Project) {
  const token = await createOneTime('verify_email', user.id, project.id, 24 * 3600);
  await sendEmail(user.email, `Verify your email for ${project.name}`, verifyEmailHtml(`${PUBLIC_URL}/verify-email?token=${token}`, project.name));
}

async function requireUser(c: Context<Env>, next: () => Promise<void>) {
  const token = c.req.header('authorization')?.match(/^Bearer (.+)$/i)?.[1] ?? fail(401, 'unauthorized', 'Missing Bearer token');
  const claims = await verifyAccessToken(token).catch(() => fail(401, 'invalid_token', 'Token is invalid or expired'));
  const user = (await one<User>('select * from users where id = $1', [claims.sub])) ?? fail(401, 'invalid_token', 'User no longer exists');
  c.set('user', user);
  c.set('projectId', claims.aud);
  await next();
}

const page = (title: string, inner: string) => `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:12vh auto;padding:0 20px;line-height:1.5;color:#111}
input,button{font:inherit;width:100%;padding:10px;margin:6px 0;box-sizing:border-box;border:1px solid #ccc;border-radius:6px}
button{background:#111;color:#fff;border:0;cursor:pointer}</style></head><body><h1>${esc(title)}</h1>${inner}</body></html>`;

// ---------- public ----------

app.get('/health', (c) => c.json({ ok: true }));
app.get('/openapi.json', (c) => c.json(openapi));
app.get('/docs', (c) => c.html(docsHtml));

// Home and privacy pages: Google requires both before the OAuth app can be published.
const REPO = 'https://github.com/DhiranReddy/auth-service';
app.get('/', (c) => c.html(page('Auth Service', `<p>One sign-in for all of Dhiran Reddy's projects: email and password, GitHub, or Google.
Each app sends you here to sign in, and gets back a short-lived token that proves who you are.</p>
<p><a href="/docs">API docs</a> · <a href="/privacy">Privacy policy</a> · <a href="${REPO}">Source code</a></p>`)));

app.get('/privacy', (c) => c.html(page('Privacy policy', `<p><b>What we store.</b> Your email address, name and profile picture (from GitHub or Google if you sign in with them),
a scrypt hash of your password if you set one, which projects you use, and session records.</p>
<p><b>Why.</b> Only to sign you in to the projects you use. Nothing is sold, shared with third parties, or used for advertising.</p>
<p><b>From Google and GitHub</b> we request only your basic profile and email address. We don't access any other data in those accounts.</p>
<p><b>Where.</b> Data is stored in a Postgres database (Neon) and the service runs on Vercel.</p>
<p><b>Deleting your data.</b> Open an issue at <a href="${REPO}/issues">${REPO}/issues</a> and we'll delete your account and everything linked to it.</p>
<p><a href="/">Home</a></p>`)));

// Vercel Cron sends `Authorization: Bearer $CRON_SECRET`.
app.get('/cron/cleanup', async (c) => {
  if (!process.env.CRON_SECRET || c.req.header('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return fail(401, 'unauthorized', 'Bad cron secret');
  await cleanup();
  return c.json({ ok: true });
});
app.get('/.well-known/jwks.json', (c) => { c.header('Cache-Control', 'public, max-age=3600'); return c.json(jwks); });

// ---------- email + password ----------

// New email -> create account. Existing email + correct password -> add this project to the account.
app.post('/signup', async (c) => {
  await rateLimit(c, 'signup', 10, 60);
  const b = await body(c);
  const project = await projectOf(b.project_id);
  const email = emailOf(b), password = passwordOf(b), name = str(b, 'name', { max: 100, optional: true }) ?? null;

  const existing = await one<User>('select * from users where email = $1', [email]);
  if (existing) {
    if (!existing.password_hash || !(await verifyPassword(password, existing.password_hash))) {
      fail(409, 'email_taken', 'An account with this email already exists. Log in with your existing password, GitHub/Google, or reset your password.');
    }
    await joinProject(existing.id, project.id);
    return c.json(await issueTokens(existing, project.id), 200);
  }

  const user = (await one<User>('insert into users (email, password_hash, name) values ($1, $2, $3) on conflict (email) do nothing returning *',
    [email, await hashPassword(password), name])) ?? fail(409, 'email_taken', 'An account with this email already exists');
  await joinProject(user.id, project.id);
  // Awaited: serverless hosts (Vercel) freeze the function once the response is sent, dropping unfinished sends.
  await sendVerification(user, project).catch(console.error);
  return c.json(await issueTokens(user, project.id), 201);
});

app.post('/login', async (c) => {
  await rateLimit(c, 'login', 20, 60);
  const b = await body(c);
  const project = await projectOf(b.project_id);
  const email = emailOf(b), password = passwordOf(b);
  await rateLimit(c, `login:${email}`, 10, 15 * 60);

  const user = await one<User>('select * from users where email = $1', [email]);
  const ok = await verifyPassword(password, user?.password_hash ?? DUMMY_HASH);
  if (!user || !user.password_hash || !ok) return fail(401, 'invalid_credentials', 'Email or password is incorrect');

  const member = await one('select 1 from user_projects where user_id = $1 and project_id = $2', [user.id, project.id]);
  if (!member) fail(403, 'not_a_member', `This account hasn't joined "${project.id}" yet. Call /signup with the same email and password to join.`);
  return c.json(await issueTokens(user, project.id));
});

// ---------- sessions ----------

app.post('/token/refresh', async (c) => {
  const token = str(await body(c), 'refresh_token', { max: 200 })!;
  const hash = sha256(token);
  const row = await one<{ user_id: string; project_id: string }>(
    `update refresh_tokens set revoked_at = now() where token_hash = $1 and revoked_at is null and expires_at > now() returning user_id, project_id`, [hash]);

  if (!row) {
    // Reusing a token that was already rotated means it probably leaked: end every session for that user+project.
    // The 30s grace avoids logging people out when two tabs refresh at the same moment.
    const old = await one<{ user_id: string; project_id: string; revoked_at: Date | null }>('select * from refresh_tokens where token_hash = $1', [hash]);
    if (old?.revoked_at && Date.now() - old.revoked_at.getTime() > 30_000) {
      await query('update refresh_tokens set revoked_at = now() where user_id = $1 and project_id = $2 and revoked_at is null', [old.user_id, old.project_id]);
    }
    return fail(401, 'invalid_refresh_token', 'Refresh token is invalid, expired or already used');
  }

  const user = await one<User>(
    `select u.* from users u join user_projects up on up.user_id = u.id where u.id = $1 and up.project_id = $2`, [row.user_id, row.project_id]);
  if (!user) return fail(401, 'invalid_refresh_token', 'Account no longer has access to this project');
  return c.json(await issueTokens(user, row.project_id));
});

// { refresh_token } ends that session; add { all: true } to end every session of that user in that project.
app.post('/logout', async (c) => {
  const b = await body(c);
  const token = str(b, 'refresh_token', { max: 200 })!;
  const row = await one('update refresh_tokens set revoked_at = now() where token_hash = $1 and revoked_at is null returning user_id, project_id', [sha256(token)]);
  if (row && (b.all === true || b.all === 'true')) {
    await query('update refresh_tokens set revoked_at = now() where user_id = $1 and project_id = $2 and revoked_at is null', [row.user_id, row.project_id]);
  }
  return c.body(null, 204);
});

app.get('/me', requireUser, async (c) => {
  const user = c.get('user');
  const projects = await query('select p.id, p.name, up.created_at as joined_at from user_projects up join projects p on p.id = up.project_id where up.user_id = $1 order by up.created_at', [user.id]);
  return c.json({ user: publicUser(user), project_id: c.get('projectId'), projects });
});

app.patch('/me', requireUser, async (c) => {
  const b = await body(c);
  const name = str(b, 'name', { max: 100 })!;
  const user = (await one<User>('update users set name = $2 where id = $1 returning *', [c.get('user').id, name]))!;
  return c.json({ user: publicUser(user) });
});

// ---------- email verification ----------

app.post('/verify-email/send', requireUser, async (c) => {
  const user = c.get('user');
  if (user.email_verified) return c.json({ ok: true, already_verified: true });
  await rateLimit(c, `verify:${user.id}`, 3, 15 * 60);
  await sendVerification(user, await projectOf(c.get('projectId')));
  return c.json({ ok: true });
});

app.get('/verify-email', async (c) => {
  const row = await consumeOneTime('verify_email', c.req.query('token'));
  if (!row) return c.html(page('Link expired', '<p>This verification link is invalid or has expired. Request a new one from the app.</p>'), 400);
  await query('update users set email_verified = true where id = $1', [row.user_id]);
  return c.html(page('Email verified', '<p>Thanks, your email is confirmed. You can close this tab.</p>'));
});

// ---------- passwords ----------

// Always 202 so this can't be used to find out which emails have accounts.
app.post('/password/forgot', async (c) => {
  await rateLimit(c, 'forgot', 5, 15 * 60);
  const b = await body(c);
  const project = await projectOf(b.project_id);
  const email = emailOf(b);
  const user = await one<User>('select * from users where email = $1', [email]);
  if (user) {
    const token = await createOneTime('reset_password', user.id, project.id, 3600);
    // Awaited for the same reason. The slower reply for real accounts reveals nothing /signup's email_taken doesn't.
    await sendEmail(email, `Reset your ${project.name} password`, resetEmailHtml(`${PUBLIC_URL}/password/reset?token=${token}`, project.name)).catch(console.error);
  }
  return c.json({ ok: true, message: 'If that email has an account, a reset link is on its way.' }, 202);
});

// The emailed link opens this form. GET never uses up the token, so email link scanners can't break it.
app.get('/password/reset', async (c) => {
  const token = c.req.query('token') ?? '';
  const valid = await one(`select 1 from one_time_tokens where token_hash = $1 and purpose = 'reset_password' and expires_at > now()`, [sha256(token)]);
  if (!valid) return c.html(page('Link expired', '<p>This reset link is invalid or has expired. Request a new one from the app.</p>'), 400);
  return c.html(page('Choose a new password', `<form method="post" action="/password/reset">
<input type="hidden" name="token" value="${esc(token)}">
<input type="password" name="password" placeholder="New password (min 8 characters)" minlength="8" maxlength="128" required autocomplete="new-password" autofocus>
<button type="submit">Update password</button></form>`));
});

app.post('/password/reset', async (c) => {
  await rateLimit(c, 'reset', 10, 15 * 60);
  const isForm = (c.req.header('content-type') ?? '').includes('form');
  const b = await body(c);
  const password = passwordOf(b);
  const row = await consumeOneTime('reset_password', b.token);
  if (!row) {
    if (isForm) return c.html(page('Link expired', '<p>This reset link is invalid or has expired.</p>'), 400);
    return fail(400, 'invalid_token', 'Reset token is invalid or expired');
  }
  // Clicking the emailed link proves ownership of the address, so mark it verified too.
  await query('update users set password_hash = $2, email_verified = true where id = $1', [row.user_id, await hashPassword(password)]);
  await query('update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null', [row.user_id]);
  await query(`delete from one_time_tokens where user_id = $1 and purpose = 'reset_password'`, [row.user_id]);
  if (isForm) return c.html(page('Password updated', '<p>Your password has been changed and you have been signed out everywhere. Go back to the app and log in.</p>'));
  return c.json({ ok: true });
});

app.post('/password/change', requireUser, async (c) => {
  const b = await body(c);
  const user = c.get('user');
  const current = str(b, 'current_password', { max: 128 })!, next = passwordOf(b, 'new_password');
  if (!user.password_hash || !(await verifyPassword(current, user.password_hash))) fail(401, 'invalid_credentials', 'Current password is incorrect');
  await query('update users set password_hash = $2 where id = $1', [user.id, await hashPassword(next)]);
  await query('update refresh_tokens set revoked_at = now() where user_id = $1 and revoked_at is null', [user.id]);
  return c.json(await issueTokens(user, c.get('projectId'))); // fresh session for this device
});

// ---------- OAuth (GitHub, Google) ----------

const providerOf = (p: string) => {
  if (p !== 'github' && p !== 'google') return fail(404, 'unknown_provider', `Unknown provider "${p}"`);
  if (!isConfigured(p)) return fail(501, 'provider_not_configured', `${p} login is not configured on this server`);
  return p as Provider;
};
const secureCookie = PUBLIC_URL.startsWith('https://');
const nonceCookie = (n: string) => `oauth_${n.slice(0, 16)}`;

// Step 1: the project sends the browser here.
app.get('/oauth/:provider', async (c) => {
  const provider = providerOf(c.req.param('provider'));
  const project = await projectOf(c.req.query('project_id'));
  const redirectUri = c.req.query('redirect_uri') ?? '';
  if (!project.redirect_urls.includes(redirectUri)) fail(400, 'invalid_redirect_uri', `redirect_uri is not registered for "${project.id}"`);

  // The nonce cookie ties the callback to this browser, which stops login CSRF.
  // One cookie per flow, so two sign-ins started in different tabs don't overwrite each other.
  const nonce = randomToken(), n = sha256(nonce);
  setCookie(c, nonceCookie(n), nonce, { httpOnly: true, secure: secureCookie, sameSite: 'Lax', path: '/oauth', maxAge: 600 });
  const state = await signState({ prov: provider, p: project.id, r: redirectUri, n });
  return c.redirect(authorizeUrl(provider, state));
});

// Step 2: GitHub/Google send the browser back here; we send it on to the project with a one-time code.
app.get('/oauth/:provider/callback', async (c) => {
  const provider = providerOf(c.req.param('provider'));
  const state = await verifyState(c.req.query('state') ?? '').catch((e) => { console.warn(`[oauth] bad state: ${e.code ?? e.message}`); return null; });
  const nonce = state && getCookie(c, nonceCookie(state.n));
  if (state) deleteCookie(c, nonceCookie(state.n), { path: '/oauth' });
  if (!state || state.prov !== provider || !nonce || sha256(nonce) !== state.n) {
    if (state) console.warn(`[oauth] ${provider} callback rejected: ${state.prov !== provider ? 'provider mismatch' : !nonce ? 'nonce cookie missing' : 'nonce mismatch'}`);
    return c.html(page('Sign-in failed', '<p>This sign-in link expired or was opened in a different browser. Go back to the app and try again.</p>'), 400);
  }

  const back = (params: Record<string, string>) => {
    const url = new URL(state.r);
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    return c.redirect(url.toString());
  };
  const code = c.req.query('code');
  if (!code) return back({ error: c.req.query('error') ?? 'access_denied' });

  const profile = await fetchProfile(provider, code).catch((e) => { console.error(e); return null; });
  if (!profile) return back({ error: 'oauth_failed' });
  if (!profile.email || !profile.emailVerified) return back({ error: 'email_not_verified' });

  const project = await one<Project>('select * from projects where id = $1', [state.p]);
  if (!project) return back({ error: 'unknown_project' });

  const user = await upsertOAuthUser(provider, profile);
  await joinProject(user.id, project.id);
  return back({ code: await createOneTime('oauth_code', user.id, project.id, 120) });
});

async function upsertOAuthUser(provider: Provider, p: Awaited<ReturnType<typeof fetchProfile>>) {
  const client = await pool.connect();
  try {
    await client.query('begin');
    const linked = (await client.query<User>(
      'select u.* from identities i join users u on u.id = i.user_id where i.provider = $1 and i.provider_user_id = $2', [provider, p.providerUserId])).rows[0];
    let user = linked;
    if (!user) {
      const byEmail = (await client.query<User>('select * from users where email = $1 for update', [p.email])).rows[0];
      if (byEmail) {
        // Link to the existing account. If its email was never verified, someone may have pre-registered it
        // with a password they know: drop that password, since the provider just proved who owns the email.
        user = (await client.query<User>(
          `update users set email_verified = true, password_hash = case when email_verified then password_hash else null end,
             name = coalesce(name, $2), avatar_url = coalesce(avatar_url, $3) where id = $1 returning *`,
          [byEmail.id, p.name, p.avatarUrl])).rows[0];
      } else {
        user = (await client.query<User>(
          'insert into users (email, email_verified, name, avatar_url) values ($1, true, $2, $3) returning *', [p.email, p.name, p.avatarUrl])).rows[0];
      }
      await client.query('insert into identities (provider, provider_user_id, user_id) values ($1, $2, $3)', [provider, p.providerUserId, user.id]);
    }
    await client.query('commit');
    return user;
  } catch (e) {
    await client.query('rollback');
    throw e;
  } finally {
    client.release();
  }
}

// Step 3: the project swaps the one-time code for tokens (from its backend or frontend).
app.post('/token/exchange', async (c) => {
  const b = await body(c);
  const row = await consumeOneTime('oauth_code', str(b, 'code', { max: 200 }));
  if (!row) return fail(400, 'invalid_code', 'Code is invalid, expired or already used');
  if (b.project_id !== undefined && b.project_id !== row.project_id) return fail(400, 'invalid_code', 'Code was issued for a different project');
  const user = (await one<User>('select * from users where id = $1', [row.user_id]))!;
  return c.json(await issueTokens(user, row.project_id!));
});

// ---------- admin (header X-Admin-Key: $ADMIN_API_KEY) ----------

const admin = new Hono<Env>();
admin.use(async (c, next) => {
  const expected = process.env.ADMIN_API_KEY;
  const given = c.req.header('x-admin-key') ?? '';
  if (!expected) return fail(404, 'not_found', 'Admin API is disabled (set ADMIN_API_KEY)');
  if (given.length !== expected.length || !timingSafeEqual(Buffer.from(given), Buffer.from(expected))) return fail(401, 'unauthorized', 'Bad admin key');
  await next();
});

function redirectUrlsOf(v: unknown) {
  if (!Array.isArray(v) || !v.every((u) => typeof u === 'string')) return fail(400, 'invalid_request', 'redirect_urls must be an array of URLs');
  for (const u of v) {
    let url: URL;
    try { url = new URL(u); } catch { return fail(400, 'invalid_request', `Not a valid URL: ${u}`); }
    if (['javascript:', 'data:', 'vbscript:', 'file:'].includes(url.protocol)) fail(400, 'invalid_request', `URL scheme not allowed: ${u}`);
  }
  return v as string[];
}

admin.get('/projects', async (c) => c.json(await query(
  'select p.*, (select count(*)::int from user_projects up where up.project_id = p.id) as user_count from projects p order by p.created_at')));

admin.post('/projects', async (c) => {
  const b = await body(c);
  const id = str(b, 'id', { max: 63 })!;
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(id)) fail(400, 'invalid_request', 'id must be lowercase letters, numbers and dashes');
  const project = await one('insert into projects (id, name, redirect_urls) values ($1, $2, $3) on conflict do nothing returning *',
    [id, str(b, 'name', { max: 100 }), redirectUrlsOf(b.redirect_urls ?? [])]);
  return project ? c.json(project, 201) : fail(409, 'project_exists', `Project "${id}" already exists`);
});

admin.patch('/projects/:id', async (c) => {
  const b = await body(c);
  const project = await one(`update projects set name = coalesce($2, name), redirect_urls = coalesce($3, redirect_urls) where id = $1 returning *`,
    [c.req.param('id'), str(b, 'name', { max: 100, optional: true }) ?? null, b.redirect_urls === undefined ? null : redirectUrlsOf(b.redirect_urls)]);
  return project ? c.json(project) : fail(404, 'unknown_project', 'No such project');
});

admin.delete('/projects/:id', async (c) => {
  const row = await one('delete from projects where id = $1 returning id', [c.req.param('id')]);
  return row ? c.body(null, 204) : fail(404, 'unknown_project', 'No such project');
});

admin.get('/projects/:id/users', async (c) => c.json(await query(
  `select u.id, u.email, u.email_verified, u.name, up.created_at as joined_at,
     array(select provider from identities i where i.user_id = u.id) as providers, (u.password_hash is not null) as has_password
   from user_projects up join users u on u.id = up.user_id where up.project_id = $1 order by up.created_at desc`, [c.req.param('id')])));

admin.delete('/projects/:id/users/:userId', async (c) => {
  const { id, userId } = c.req.param();
  if (!/^[0-9a-f-]{36}$/i.test(userId)) fail(404, 'unknown_user', 'No such user');
  await query('delete from user_projects where project_id = $1 and user_id = $2', [id, userId]);
  await query('update refresh_tokens set revoked_at = now() where project_id = $1 and user_id = $2 and revoked_at is null', [id, userId]);
  return c.body(null, 204);
});

app.route('/admin', admin);

export default app; // Vercel's zero-config Hono entrypoint
