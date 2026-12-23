# auth-service

[![auth-service: one sign-in shared by every app I build. A sample access token issued by auth.dhiranreddy.cyou, with email and password, GitHub and Google sign-in.](.github/social-preview.png)](https://auth.dhiranreddy.cyou)

A self-hosted authentication service that many apps can share. One user database handles email/password, GitHub and Google sign-in, and issues JWTs scoped to each app.

[![test](https://github.com/DhiranReddy/auth-service/actions/workflows/test.yml/badge.svg)](https://github.com/DhiranReddy/auth-service/actions/workflows/test.yml)
![Node](https://img.shields.io/badge/node-26-339933?logo=node.js&logoColor=white)
![Hono](https://img.shields.io/badge/Hono-5-E36002?logo=hono&logoColor=white)
![Postgres](https://img.shields.io/badge/Postgres-Neon-4169E1?logo=postgresql&logoColor=white)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

## Features

- **Email & password**: sign up, log in, email verification, forgot/reset password (hosted reset page), change password
- **Social login**: GitHub and Google OAuth, with a per-project allowlist of redirect URLs
- **One identity across apps**: the same email via password, GitHub or Google maps to one user, who can join any number of projects
- **Project-scoped JWTs**: RS256 access tokens with `aud` set to the project, verifiable offline through a JWKS endpoint
- **Sessions**: rotating refresh tokens with reuse detection, logout from one device or all devices
- **Admin API**: register projects, manage redirect URLs, list and remove users
- **Hardening**: scrypt password hashing, rate limits, single-use hashed tokens, login-CSRF protection, protection against an account being claimed before its owner verifies it

## How it works

```mermaid
sequenceDiagram
    participant App as Your app
    participant Auth as auth-service
    participant P as GitHub / Google
    App->>Auth: POST /login {email, password, project_id}
    Auth-->>App: access_token (aud = project_id) + refresh_token
    Note over App: or, for social login:
    App->>Auth: redirect to /oauth/github?project_id&redirect_uri
    Auth->>P: authorize
    P-->>Auth: /oauth/github/callback
    Auth-->>App: redirect_uri?code=...
    App->>Auth: POST /token/exchange {code}
    Auth-->>App: access_token + refresh_token
    App->>App: verify JWT locally using /.well-known/jwks.json
```

Each app (a **project**) is registered once. Users sign up to a project. Signing up to another project with the same credentials adds that project to their account. Your app's backend verifies tokens with the public key and never calls this service on each request.

## Tech stack

[Node.js](https://nodejs.org) (native TypeScript) · [Hono](https://hono.dev) · [PostgreSQL](https://www.postgresql.org) / [Neon](https://neon.tech) · [jose](https://github.com/panva/jose) · [Resend](https://resend.com) for email

## Getting started

### Prerequisites

- Node.js 23.6 or newer
- A Postgres database ([Neon](https://neon.tech) free tier works)

### Installation

```bash
git clone https://github.com/DhiranReddy/auth-service.git
cd auth-service
npm install
cp .env.example .env
npm run keygen      # prints JWT_PRIVATE_KEY=... → paste into .env
```

Fill in `.env`, then:

```bash
npm run migrate     # creates tables (idempotent)
npm run dev         # http://localhost:4000
```

### Environment variables

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | yes | Postgres connection string |
| `JWT_PRIVATE_KEY` | yes | RSA private key (PEM) from `npm run keygen`. Rotating it invalidates all tokens |
| `PUBLIC_URL` | yes | Public base URL of this service. Used for OAuth callbacks, email links and the JWT `iss` claim |
| `ADMIN_API_KEY` | yes | Secret for `/admin/*`. The admin API is disabled when unset |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | no | Enables GitHub login |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | no | Enables Google login |
| `RESEND_API_KEY` | no | Sends emails through Resend. When unset, emails are logged to the console |
| `EMAIL_FROM` | no | Sender address, e.g. `Auth <auth@yourdomain.com>` |
| `TRUST_PROXY` | no | Set to `1` behind a load balancer or on Vercel so rate limits use `X-Forwarded-For` |
| `CRON_SECRET` | no | Protects `/cron/cleanup`. Vercel Cron sends it automatically |
| `PORT` | no | Defaults to `4000` |

### OAuth providers

<details>
<summary><b>GitHub</b></summary>

1. GitHub → **Settings → Developer settings → OAuth Apps → New OAuth App**
2. Homepage URL: your `PUBLIC_URL`
3. Authorization callback URL: `{PUBLIC_URL}/oauth/github/callback`
4. Copy the Client ID and generate a Client Secret

An app can have up to 10 redirect URIs. Use **Add redirect URI** to register both local and production callbacks.
</details>

<details>
<summary><b>Google</b></summary>

1. Google Cloud Console → **APIs & Services → OAuth consent screen**: choose External, then add the `openid`, `email` and `profile` scopes. **Publish** the app so users other than the listed test users can sign in.
2. **Credentials → Create credentials → OAuth client ID → Web application**
3. Authorized redirect URI: `{PUBLIC_URL}/oauth/google/callback`
4. Copy the Client ID and Client Secret
</details>

### Register a project

```bash
curl -X POST http://localhost:4000/admin/projects \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"id":"my-app","name":"My App","redirect_urls":["http://localhost:3000/auth/callback"]}'
```

OAuth only sends users back to a URL in `redirect_urls`, and it must match exactly.

## API reference

Interactive docs: **[auth.dhiranreddy.cyou/docs](https://auth.dhiranreddy.cyou/docs)** (Swagger UI; spec at `/openapi.json`). Use **Authorize** to paste an `access_token` or the admin key, then *Try it out*.

Request bodies are JSON. Errors return `{ "error": "<code>", "message": "<text>" }`.

### Authentication

Most endpoints are public, since they are how a user gets a token in the first place. Endpoints marked 🔒 need the `access_token` from a token response, sent as `Authorization: Bearer <access_token>`. Admin endpoints use the `X-Admin-Key` header instead.

**Token response** (returned by signup, login, refresh, exchange and password change):

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "q8Xn...",
  "project_id": "my-app",
  "user": { "id": "uuid", "email": "jane@example.com", "email_verified": false, "name": "Jane", "avatar_url": null }
}
```

Access token claims: `sub` (user id), `aud` (project id), `iss`, `email`, `email_verified`, `name`. They expire after 15 minutes, and refresh tokens after 30 days.

### Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/signup` | | `{email, password, project_id, name?}`: creates an account (201), or adds the project to an existing account if the password matches (200). Otherwise `409 email_taken` |
| `POST` | `/login` | | `{email, password, project_id}`: `403 not_a_member` if the user hasn't joined the project |
| `POST` | `/token/refresh` | | `{refresh_token}`: returns a new token pair; the old refresh token is revoked |
| `POST` | `/token/exchange` | | `{code, project_id?}`: swaps an OAuth code (single-use, 2 min) for tokens |
| `POST` | `/logout` | | `{refresh_token, all?}`: revokes the session, or all sessions in the project |
| `GET` | `/me` | 🔒 | Current user, current project and every project joined |
| `PATCH` | `/me` | 🔒 | `{name}` |
| `POST` | `/password/change` | 🔒 | `{current_password, new_password}`: signs out other sessions |
| `POST` | `/password/forgot` | | `{email, project_id}`: always `202` |
| `GET` `POST` | `/password/reset` | | Hosted reset form opened from the emailed link; also accepts JSON `{token, password}` |
| `POST` | `/verify-email/send` | 🔒 | Resends the verification email |
| `GET` | `/verify-email?token=` | | Link from the verification email |
| `GET` | `/oauth/{github\|google}` | | `?project_id=&redirect_uri=`: starts social login |
| `GET` | `/.well-known/jwks.json` | | Public signing keys |
| `GET` | `/health` | | Liveness check |

**Admin** (`X-Admin-Key`): `GET` `POST /admin/projects` · `PATCH` `DELETE /admin/projects/:id` · `GET /admin/projects/:id/users` · `DELETE /admin/projects/:id/users/:userId`

### OAuth errors

When social login fails, the user is redirected to `redirect_uri?error=<code>`, where the code is `access_denied`, `oauth_failed` or `email_not_verified`.

## Integrating with your app

**1. Sign the user in**: call `/signup` or `/login`, or redirect to `/oauth/github?project_id=my-app&redirect_uri=...` and exchange the returned `code` at `/token/exchange`.

**2. Send the access token** to your own API: `Authorization: Bearer <access_token>`.

**3. Verify it in your backend**:

```js
import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL('https://auth.example.com/.well-known/jwks.json'));

export async function authenticate(req) {
  const token = req.headers.authorization?.replace(/^Bearer /, '');
  const { payload } = await jwtVerify(token, JWKS, {
    issuer: 'https://auth.example.com',
    audience: 'my-app', // rejects tokens issued for other projects
  });
  return { id: payload.sub, email: payload.email };
}
```

**4. Refresh**: when your API returns 401, call `/token/refresh` with the stored refresh token and retry.

Any language with a JWT library can verify the tokens (RS256 + JWKS).

## Deployment

### Vercel (recommended, free)

The app's default export is picked up by Vercel's zero-config Hono support, and it runs as a serverless function that doesn't sleep.

1. Import the repo in Vercel (**Add New → Project**). No build settings are needed.
2. In **Settings → Environment Variables**, paste your production env (not the local `.env`: `PUBLIC_URL` must be the production URL, or OAuth sends users back to localhost). Also set `TRUST_PROXY=1` and `CRON_SECRET` to a random string. Vercel requires `PUBLIC_URL` to be a *Config* variable, not a *Secret*, because of its `PUBLIC_` prefix.
3. Run `npm run migrate` against the production database whenever `schema.sql` changes.
4. Add `{PUBLIC_URL}/oauth/github/callback` and `{PUBLIC_URL}/oauth/google/callback` to your GitHub app and Google client.

`vercel.json` schedules a daily cleanup of expired tokens through Vercel Cron.

### Email

Verification and password-reset emails go through [Resend](https://resend.com) when `RESEND_API_KEY` is set (a send-only key is enough). `EMAIL_FROM` must be on a domain verified in Resend, e.g. `Auth Service <auth@your-domain>`. Without a key, emails are only logged.

### Rotating the signing key

1. `npm run keygen`, and replace `JWT_PRIVATE_KEY` in production with the new key. Redeploy.
2. That's it. The key id (`kid`) is the key's thumbprint, so apps that verify with a remote JWKS (like `jose`'s `createRemoteJWKSet`) fetch the new key when they first see the new `kid`.

Access tokens signed with the old key are rejected right away. They last at most 15 minutes, and refresh tokens are stored in the database, not signed, so apps simply refresh and carry on. GitHub or Google sign-ins in progress at that moment (up to 10 minutes) have to start again.

### Any Node host

1. Set the environment variables, with `PUBLIC_URL=https://your-domain` and `TRUST_PROXY=1`
2. Release command: `npm run migrate`
3. Start command: `npm start` (runs `src/serve.ts`, which also runs the cleanup hourly)
4. Add the production callback URLs to your GitHub and Google OAuth apps

## Testing

The test suite runs every flow against a real Postgres database, with GitHub's API mocked.

```bash
createdb auth_test
TEST_DATABASE_URL=postgres://localhost/auth_test npm test   # ⚠️ wipes this database
```

GitHub Actions runs the same suite against a throwaway Postgres on every push and pull request (`.github/workflows/test.yml`).

## Project structure

```
src/
  app.ts       routes and handlers
  crypto.ts    password hashing, JWT signing, JWKS
  oauth.ts     GitHub and Google providers
  email.ts     email delivery and templates
  openapi.ts   OpenAPI spec and the /docs page
  db.ts        Postgres pool
  serve.ts     Node server for non-Vercel hosts
scripts/       migrate, keygen
schema.sql     database schema
test/          end-to-end tests, and a check that the spec matches the routes
```

## License

[MIT](LICENSE)
