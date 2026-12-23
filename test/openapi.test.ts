// Fails when a route is added or removed without updating src/openapi.ts. Needs no database.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

process.env.DATABASE_URL ??= 'postgres://unused.invalid/none'; // the pool only connects on first query
process.env.JWT_PRIVATE_KEY ??=generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const { app } = await import('../src/app.ts');
const { openapi } = await import('../src/openapi.ts');

// Pages, redirects and internal hooks, not API calls.
const UNDOCUMENTED = ['GET /', 'GET /privacy', 'GET /docs', 'GET /openapi.json', 'GET /cron/cleanup',
  'GET /verify-email', 'GET /password/reset', 'GET /oauth/{provider}/callback'];

test('every route is in the OpenAPI spec, and the spec has nothing extra', () => {
  const routes = new Set(app.routes.filter((r) => r.method !== 'ALL')
    .map((r) => `${r.method} ${r.path.replace(/:(\w+)/g, '{$1}')}`));
  const documented = new Set(Object.entries(openapi.paths).flatMap(([p, ops]) => Object.keys(ops).map((m) => `${m.toUpperCase()} ${p}`)));
  for (const r of UNDOCUMENTED) routes.delete(r);
  assert.deepEqual([...routes].filter((r) => !documented.has(r)), [], 'routes missing from the spec');
  assert.deepEqual([...documented].filter((r) => !routes.has(r)), [], 'spec paths with no route');
});

test('/docs and /openapi.json are served', async () => {
  const docs = await app.request('/docs');
  assert.equal(docs.status, 200);
  assert.match(await docs.text(), /integrity="sha384-/);
  const spec = await (await app.request('/openapi.json')).json();
  assert.equal(spec.openapi, '3.1.0');
});
