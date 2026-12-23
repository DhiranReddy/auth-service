// OpenAPI spec for /openapi.json and the Swagger UI page at /docs. Keep in step with app.ts routes.
import { ISSUER } from './crypto.ts';

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const str = (description?: string, extra: Record<string, unknown> = {}) => ({ type: 'string', ...(description && { description }), ...extra });
const body = (properties: Record<string, unknown>, required: string[]) =>
  ({ required: true, content: { 'application/json': { schema: { type: 'object', properties, required } } } });
const ok = (description: string, schema: unknown = ref('Ok')) => ({ description, content: { 'application/json': { schema } } });
const err = (description: string) => ({ description, content: { 'application/json': { schema: ref('Error') } } });
const query = (name: string, description: string, required = true) => ({ name, in: 'query', required, description, schema: { type: 'string' } });
const path = (name: string, description: string, schema: unknown = { type: 'string' }) => ({ name, in: 'path', required: true, description, schema });

const projectId = str('Your project id, e.g. "loop-pilot"');
const email = str(undefined, { format: 'email', maxLength: 254 });
const password = str('8 to 128 characters', { format: 'password', minLength: 8, maxLength: 128 });
const bearer = [{ bearerAuth: [] }];
const admin = { security: [{ adminKey: [] }], tags: ['Admin'] };
const tokens = (description: string) => ok(description, ref('Tokens'));
const limited = err('rate_limited');

export const openapi = {
  openapi: '3.1.0',
  info: {
    title: 'Auth Service',
    version: '1.0.0',
    description: `One sign-in for every project: email and password, GitHub, or Google.

**Tokens.** Sign-in returns a 15-minute RS256 access token (JWT, \`aud\` = project id, \`iss\` = \`${ISSUER}\`) and a 30-day refresh token that rotates on every use. Verify access tokens in your project with the keys at \`/.well-known/jwks.json\`.

**Try it here.** Endpoints marked with a lock need **Authorize**: paste an \`access_token\` (without "Bearer") under *bearerAuth*, or the admin key under *adminKey*. GitHub and Google sign-in are browser redirects, so open \`/oauth/{provider}\` in a tab instead of using *Try it out*.`,
  },
  servers: [{ url: ISSUER }],
  tags: [
    { name: 'Email & password' }, { name: 'GitHub & Google' }, { name: 'Session' },
    { name: 'Account', description: 'Need a Bearer access token' }, { name: 'Admin', description: 'Need the X-Admin-Key header' }, { name: 'Service' },
  ],
  paths: {
    '/signup': { post: {
      tags: ['Email & password'], summary: 'Create an account, or join a project with an existing one',
      description: 'A new email creates the account (201). An existing account with the correct password joins this project (200). Sends a verification email.',
      requestBody: body({ project_id: projectId, email, password, name: str(undefined, { maxLength: 100 }) }, ['project_id', 'email', 'password']),
      responses: { 201: tokens('Account created'), 200: tokens('Existing account joined this project'), 400: err('invalid_request / invalid_email'), 404: err('unknown_project'), 409: err('email_taken'), 429: limited },
    } },
    '/login': { post: {
      tags: ['Email & password'], summary: 'Log in to a project',
      requestBody: body({ project_id: projectId, email, password }, ['project_id', 'email', 'password']),
      responses: { 200: tokens('Signed in'), 401: err('invalid_credentials'), 403: err('not_a_member: call /signup with the same email and password to join'), 404: err('unknown_project'), 429: limited },
    } },
    '/password/forgot': { post: {
      tags: ['Email & password'], summary: 'Email a password reset link',
      description: 'Always answers 202, so it never reveals whether an email has an account. The link opens a hosted reset form.',
      requestBody: body({ project_id: projectId, email }, ['project_id', 'email']),
      responses: { 202: ok('Sent if the account exists'), 404: err('unknown_project'), 429: limited },
    } },
    '/password/reset': { post: {
      tags: ['Email & password'], summary: 'Set a new password with the emailed token',
      description: 'Also marks the email verified and signs the user out everywhere. Normally submitted by the hosted form at `GET /password/reset?token=…`.',
      requestBody: body({ token: str('From the reset link'), password }, ['token', 'password']),
      responses: { 200: ok('Password changed'), 400: err('invalid_token'), 429: limited },
    } },
    '/oauth/{provider}': { get: {
      tags: ['GitHub & Google'], summary: 'Start GitHub or Google sign-in (browser redirect)',
      description: 'Send the user\'s browser here. After sign-in they return to `redirect_uri?code=…` (or `?error=…`). Exchange the code within 2 minutes at `/token/exchange`. `redirect_uri` must be registered for the project.',
      parameters: [path('provider', 'github or google', { type: 'string', enum: ['github', 'google'] }), query('project_id', 'Your project id'), query('redirect_uri', 'Where to send the user back; must be registered for the project')],
      responses: { 302: { description: 'Redirect to GitHub or Google' }, 400: err('invalid_redirect_uri'), 404: err('unknown_project / unknown_provider') },
    } },
    '/token/exchange': { post: {
      tags: ['GitHub & Google'], summary: 'Swap the one-time code for tokens',
      requestBody: body({ code: str('The ?code= from the redirect'), project_id: str('Optional: rejects a code issued for another project') }, ['code']),
      responses: { 200: tokens('Signed in'), 400: err('invalid_code') },
    } },
    '/token/refresh': { post: {
      tags: ['Session'], summary: 'Get new tokens',
      description: 'The refresh token is single-use: store the new one. Reusing an old one (after a 30-second grace) ends every session for that user in that project.',
      requestBody: body({ refresh_token: str() }, ['refresh_token']),
      responses: { 200: tokens('New token pair'), 401: err('invalid_refresh_token') },
    } },
    '/logout': { post: {
      tags: ['Session'], summary: 'End a session',
      requestBody: body({ refresh_token: str(), all: { type: 'boolean', description: 'End every session of this user in this project' } }, ['refresh_token']),
      responses: { 204: { description: 'Signed out (also when the token was already invalid)' } },
    } },
    '/me': {
      get: { tags: ['Account'], security: bearer, summary: 'The signed-in user and their projects',
        responses: { 200: ok('Current user', { type: 'object', properties: { user: ref('User'), project_id: str(), projects: { type: 'array', items: { type: 'object', properties: { id: str(), name: str(), joined_at: str(undefined, { format: 'date-time' }) } } } } }), 401: err('unauthorized / invalid_token') } },
      patch: { tags: ['Account'], security: bearer, summary: 'Change display name',
        requestBody: body({ name: str(undefined, { maxLength: 100 }) }, ['name']),
        responses: { 200: ok('Updated', { type: 'object', properties: { user: ref('User') } }), 401: err('unauthorized / invalid_token') } },
    },
    '/password/change': { post: {
      tags: ['Account'], security: bearer, summary: 'Change password (signs out other devices)',
      requestBody: body({ current_password: str(undefined, { format: 'password' }), new_password: password }, ['current_password', 'new_password']),
      responses: { 200: tokens('Changed; fresh tokens for this device'), 401: err('invalid_credentials / invalid_token') },
    } },
    '/verify-email/send': { post: {
      tags: ['Account'], security: bearer, summary: 'Resend the verification email',
      responses: { 200: ok('Sent, or already verified'), 401: err('unauthorized / invalid_token'), 429: limited },
    } },
    '/admin/projects': {
      get: { ...admin, summary: 'List projects with user counts', responses: { 200: ok('Projects', { type: 'array', items: ref('Project') }), 401: err('unauthorized') } },
      post: { ...admin, summary: 'Register a project',
        requestBody: body({ id: str('Lowercase letters, numbers and dashes', { pattern: '^[a-z0-9][a-z0-9-]{1,62}$' }), name: str(undefined, { maxLength: 100 }), redirect_urls: { type: 'array', items: str(undefined, { format: 'uri' }), description: 'Allowed OAuth redirect_uri values' } }, ['id', 'name']),
        responses: { 201: ok('Created', ref('Project')), 400: err('invalid_request'), 401: err('unauthorized'), 409: err('project_exists') } },
    },
    '/admin/projects/{id}': {
      patch: { ...admin, summary: 'Rename a project or replace its redirect URLs', parameters: [path('id', 'Project id')],
        requestBody: body({ name: str(), redirect_urls: { type: 'array', items: str(undefined, { format: 'uri' }) } }, []),
        responses: { 200: ok('Updated', ref('Project')), 401: err('unauthorized'), 404: err('unknown_project') } },
      delete: { ...admin, summary: 'Delete a project (users keep their accounts)', parameters: [path('id', 'Project id')],
        responses: { 204: { description: 'Deleted' }, 401: err('unauthorized'), 404: err('unknown_project') } },
    },
    '/admin/projects/{id}/users': { get: {
      ...admin, summary: 'Members of a project', parameters: [path('id', 'Project id')],
      responses: { 200: ok('Members', { type: 'array', items: { type: 'object', properties: { id: str(), email: str(), email_verified: { type: 'boolean' }, name: str(), joined_at: str(undefined, { format: 'date-time' }), providers: { type: 'array', items: str() }, has_password: { type: 'boolean' } } } }), 401: err('unauthorized') },
    } },
    '/admin/projects/{id}/users/{userId}': { delete: {
      ...admin, summary: 'Remove a user from a project and end their sessions there', parameters: [path('id', 'Project id'), path('userId', 'User id', { type: 'string', format: 'uuid' })],
      responses: { 204: { description: 'Removed' }, 401: err('unauthorized'), 404: err('unknown_user') },
    } },
    '/.well-known/jwks.json': { get: { tags: ['Service'], summary: 'Public keys for verifying access tokens', responses: { 200: ok('JWKS', { type: 'object', properties: { keys: { type: 'array', items: { type: 'object' } } } }) } } },
    '/health': { get: { tags: ['Service'], summary: 'Health check', responses: { 200: ok('Up') } } },
  },
  components: {
    securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT', description: 'An access_token from sign-in' },
      adminKey: { type: 'apiKey', in: 'header', name: 'X-Admin-Key' },
    },
    schemas: {
      Ok: { type: 'object', properties: { ok: { type: 'boolean' } } },
      Error: { type: 'object', properties: { error: str('Machine-readable code'), message: str() }, required: ['error', 'message'] },
      User: { type: 'object', properties: { id: str(undefined, { format: 'uuid' }), email: str(), email_verified: { type: 'boolean' }, name: { type: ['string', 'null'] }, avatar_url: { type: ['string', 'null'] } } },
      Tokens: { type: 'object', properties: {
        access_token: str('JWT, expires in 15 minutes'), token_type: str(undefined, { const: 'Bearer' }), expires_in: { type: 'integer', example: 900 },
        refresh_token: str('Single-use, lasts 30 days'), project_id: str(), user: ref('User'),
      } },
      Project: { type: 'object', properties: { id: str(), name: str(), redirect_urls: { type: 'array', items: str() }, created_at: str(undefined, { format: 'date-time' }), user_count: { type: 'integer' } } },
    },
  },
};

// Swagger UI from jsDelivr, pinned with integrity hashes (the page handles tokens and the admin key).
const SWAGGER = 'https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0';
export const docsHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Auth Service API</title>
<link rel="stylesheet" href="${SWAGGER}/swagger-ui.css" integrity="sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc" crossorigin="anonymous">
</head><body><div id="ui"></div>
<script src="${SWAGGER}/swagger-ui-bundle.js" integrity="sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+" crossorigin="anonymous"></script>
<script>SwaggerUIBundle({ url: '/openapi.json', dom_id: '#ui', deepLinking: true, tryItOutEnabled: true });</script>
</body></html>`;
