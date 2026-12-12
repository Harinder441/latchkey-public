import { handle } from 'hono/vercel';
import { createApp } from '../src/app.js';
import { postgresDb } from '../src/db.js';
import { readEnv } from '../src/env.js';

const env = readEnv();
const handler = handle(createApp({ db: postgresDb(env.databaseUrl), env, fetch }));

export const GET = handler;
export const POST = handler;
export const PUT = handler;
export const PATCH = handler;
export const DELETE = handler;
export const HEAD = handler;
export const OPTIONS = handler;
