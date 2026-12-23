export type Provider = 'github' | 'google';
export type Profile = { providerUserId: string; email: string | null; emailVerified: boolean; name: string | null; avatarUrl: string | null };

const PUBLIC_URL = process.env.PUBLIC_URL ?? 'http://localhost:4000';
export const callbackUrl = (p: Provider) => `${PUBLIC_URL}/oauth/${p}/callback`;

const creds = (p: Provider) => {
  const id = process.env[`${p.toUpperCase()}_CLIENT_ID`];
  const secret = process.env[`${p.toUpperCase()}_CLIENT_SECRET`];
  return id && secret ? { id, secret } : null;
};
export const isConfigured = (p: Provider) => creds(p) !== null;

export function authorizeUrl(p: Provider, state: string) {
  const { id } = creds(p)!;
  if (p === 'github') {
    return 'https://github.com/login/oauth/authorize?' + new URLSearchParams({
      client_id: id, redirect_uri: callbackUrl(p), scope: 'read:user user:email', state, allow_signup: 'true',
    });
  }
  return 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
    client_id: id, redirect_uri: callbackUrl(p), response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account',
  });
}

async function json(res: Response) {
  if (!res.ok) throw new Error(`${res.url} -> ${res.status}: ${await res.text()}`);
  return res.json() as Promise<any>;
}

export async function fetchProfile(p: Provider, code: string): Promise<Profile> {
  const { id, secret } = creds(p)!;
  const form = { client_id: id, client_secret: secret, code, redirect_uri: callbackUrl(p) };

  if (p === 'github') {
    const tok = await json(await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST', headers: { Accept: 'application/json' }, body: new URLSearchParams(form),
    }));
    if (!tok.access_token) throw new Error(`github token error: ${tok.error_description ?? tok.error}`);
    const headers = { Authorization: `Bearer ${tok.access_token}`, 'User-Agent': 'auth-service', Accept: 'application/vnd.github+json' };
    const [user, emails] = await Promise.all([
      json(await fetch('https://api.github.com/user', { headers })),
      json(await fetch('https://api.github.com/user/emails', { headers })),
    ]);
    const primary = (emails as any[]).find((e) => e.primary && e.verified) ?? (emails as any[]).find((e) => e.verified);
    return {
      providerUserId: String(user.id),
      email: primary?.email?.toLowerCase() ?? null,
      emailVerified: !!primary,
      name: user.name ?? user.login,
      avatarUrl: user.avatar_url ?? null,
    };
  }

  const tok = await json(await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', body: new URLSearchParams({ ...form, grant_type: 'authorization_code' }),
  }));
  const info = await json(await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${tok.access_token}` },
  }));
  return {
    providerUserId: info.sub,
    email: info.email?.toLowerCase() ?? null,
    emailVerified: info.email_verified === true,
    name: info.name ?? null,
    avatarUrl: info.picture ?? null,
  };
}
