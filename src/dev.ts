import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { postgresDb } from './db.js';
import { readEnv } from './env.js';

const env = readEnv();
const port = Number(process.env.PORT ?? 8787);
serve({ fetch: createApp({ db: postgresDb(env.databaseUrl), env, fetch }).fetch, port });
console.log(`latchkey on http://localhost:${port}`);
