import { serve } from '@hono/node-server';
import { app } from './app.ts';
import { query } from './db.ts';

const port = Number(process.env.PORT ?? 4000);
serve({ fetch: app.fetch, port }, () => console.log(`auth service on http://localhost:${port}`));

// Housekeeping: drop expired one-time tokens and refresh tokens dead for a week.
const cleanup = () => Promise.all([
  query('delete from one_time_tokens where expires_at < now()'),
  query(`delete from refresh_tokens where expires_at < now() - interval '7 days' or revoked_at < now() - interval '7 days'`),
]).catch(console.error);
cleanup();
setInterval(cleanup, 60 * 60 * 1000).unref();
