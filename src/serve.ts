// Long-running Node server, for hosts other than Vercel (npm start).
import { serve } from '@hono/node-server';
import { app, cleanup } from './app.ts';

const port = Number(process.env.PORT ?? 4000);
serve({ fetch: app.fetch, port }, () => console.log(`auth service on http://localhost:${port}`));

const run = () => cleanup().catch(console.error);
run();
setInterval(run, 60 * 60 * 1000).unref();
