import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { createApp, type Deps } from '../src/app.js';
import { encryptCredential, newClientKey } from '../src/crypto.js';
import * as store from '../src/db.js';
import type { Db } from '../src/db.js';
import type { Env } from '../src/env.js';
import type { Account, Credential, Slice } from '../src/types.js';

const MIGRATIONS = join(import.meta.dirname, '../supabase/migrations');
const TABLES = 'client_oauth, proposals, oauth_states, passkeys, audit, grants, clients, slices, accounts';

export const testEnv: Env = {
  databaseUrl: 'pglite://memory',
  masterKey: Buffer.alloc(32, 7),
  sessionSecret: 'test-session-secret',
  adminSetupToken: 'test-setup-token',
  publicUrl: 'https://latchkey.test',
  googleClientId: 'google-client',
  googleClientSecret: 'google-secret',
};

export async function testDb(): Promise<{ db: Db; reset: () => Promise<void> }> {
  const pg = new PGlite();
  for (const file of readdirSync(MIGRATIONS).sort()) await pg.exec(readFileSync(join(MIGRATIONS, file), 'utf8'));
  const db: Db = {
    query: async (text, params = []) => (await pg.query(text, params)).rows as never,
    transaction: (fn) =>
      pg.transaction(async (tx) => {
        const txDb: Db = { query: async (text, params = []) => (await tx.query(text, params)).rows as never, transaction: (inner) => inner(txDb) };
        return fn(txDb);
      }),
  };
  return { db, reset: async () => void (await pg.exec(`truncate ${TABLES} cascade`)) };
}

export type FetchHandler = (url: string, init: RequestInit) => Response | Promise<Response>;

export function fakeFetch(handler: FetchHandler): typeof fetch & { calls: Array<{ url: string; init: RequestInit }> } {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fn = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = input instanceof Request ? input.url : String(input);
    calls.push({ url, init });
    return handler(url, init);
  }) as typeof fetch & { calls: typeof calls };
  fn.calls = calls;
  return fn;
}

export function testApp(db: Db, fetchFn: typeof fetch = fakeFetch(() => new Response('no fetch expected', { status: 599 }))) {
  const deps: Deps = { db, env: testEnv, fetch: fetchFn };
  return { app: createApp(deps), deps };
}

export async function seedClient(db: Db, id = 'mac'): Promise<string> {
  const { key, hash } = newClientKey(id);
  await store.createClient(db, id, id, hash);
  return key;
}

export async function seedSlice(
  db: Db,
  account: Pick<Account, 'name' | 'kind'> & Partial<Pick<Account, 'config' | 'label'>>,
  slice: Partial<Pick<Slice, 'name' | 'scope' | 'tools' | 'methods' | 'paths' | 'blockedPaths'>> & { credential?: Credential } = {},
): Promise<Slice> {
  const created = await store.createAccount(db, { label: '', config: {}, ...account });
  const row = await store.createSlice(db, {
    accountId: created.id,
    name: slice.name ?? `${account.name.replace(/-/g, '_')}_all`,
    scope: slice.scope ?? '',
    tools: slice.tools ?? null,
    methods: slice.methods ?? null,
    paths: slice.paths ?? null,
    blockedPaths: slice.blockedPaths ?? null,
  });
  if (slice.credential) {
    await store.updateSlice(db, row.id, { credentialEnc: encryptCredential(slice.credential, testEnv.masterKey), status: 'ok' });
  }
  return row;
}
