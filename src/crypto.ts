import { createHash, createPrivateKey, createPublicKey, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { SignJWT, jwtVerify, exportJWK, calculateJwkThumbprint, type JWTPayload } from 'jose';

const scryptAsync = promisify(scrypt) as (pw: string, salt: Buffer, len: number, opts: object) => Promise<Buffer>;

// --- passwords (scrypt, OWASP-ish params) ---
const N = 2 ** 15, r = 8, p = 1, KEYLEN = 64;

export async function hashPassword(password: string) {
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, KEYLEN, { N, r, p, maxmem: 64 * 1024 * 1024 });
  return `scrypt$${N}$${r}$${p}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export async function verifyPassword(password: string, stored: string) {
  const [algo, n, rr, pp, salt, hash] = stored.split('$');
  if (algo !== 'scrypt') return false;
  const expected = Buffer.from(hash, 'base64url');
  const actual = await scryptAsync(password, Buffer.from(salt, 'base64url'), expected.length, {
    N: +n, r: +rr, p: +pp, maxmem: 64 * 1024 * 1024,
  });
  return timingSafeEqual(actual, expected);
}

// A real hash to compare against when the user doesn't exist, so timing doesn't leak which emails are registered.
export const DUMMY_HASH = await hashPassword(randomBytes(16).toString('hex'));

// --- opaque tokens (refresh, email links, oauth codes): only the sha256 is stored ---
export const randomToken = () => randomBytes(32).toString('base64url');
export const sha256 = (s: string) => createHash('sha256').update(s).digest('base64url');

// --- JWT (RS256 so any JWT library in any language can verify it) ---
const pem = process.env.JWT_PRIVATE_KEY?.replace(/\\n/g, '\n');
if (!pem) throw new Error('JWT_PRIVATE_KEY is required (run: npm run keygen)');
export const ISSUER = process.env.ISSUER ?? process.env.PUBLIC_URL ?? 'http://localhost:4000';
const privateKey = createPrivateKey(pem);
const publicKey = createPublicKey(privateKey);
const publicJwk = await exportJWK(publicKey);
const kid = await calculateJwkThumbprint(publicJwk);
export const jwks = { keys: [{ ...publicJwk, kid, alg: 'RS256', use: 'sig' }] };

export const ACCESS_TTL_SEC = 15 * 60;
export const REFRESH_TTL_SEC = 30 * 24 * 60 * 60;

export function signAccessToken(claims: { sub: string; aud: string; email: string; email_verified: boolean; name: string | null }) {
  const { sub, aud, ...rest } = claims;
  return new SignJWT(rest)
    .setProtectedHeader({ alg: 'RS256', kid, typ: 'at+jwt' })
    .setIssuer(ISSUER).setSubject(sub).setAudience(aud)
    .setIssuedAt().setExpirationTime(`${ACCESS_TTL_SEC}s`)
    .sign(privateKey);
}

export async function verifyAccessToken(token: string) {
  const { payload } = await jwtVerify(token, publicKey, { issuer: ISSUER, algorithms: ['RS256'], typ: 'at+jwt' });
  return payload as JWTPayload & { sub: string; aud: string };
}

// OAuth `state`: signed, short-lived, carries where to send the user back. No server-side storage needed.
export function signState(data: Record<string, string>) {
  return new SignJWT(data).setProtectedHeader({ alg: 'RS256', kid })
    .setIssuer(ISSUER).setAudience('oauth-state').setExpirationTime('10m').sign(privateKey);
}

export async function verifyState(state: string) {
  const { payload } = await jwtVerify(state, publicKey, { issuer: ISSUER, audience: 'oauth-state' });
  return payload as Record<string, string>;
}
