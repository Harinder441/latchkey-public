import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, beforeEach, expect, test } from 'vitest';
import { decryptCredential, encryptCredential, hashMatches, newClientKey, parseClientKey } from '../src/crypto.js';
import * as store from '../src/db.js';
import type { Db } from '../src/db.js';
import { seedClient, seedSlice, testDb, testEnv } from './helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

test('loadClientAccess returns the client with only its granted slices', async () => {
  await seedClient(db, 'mac');
  const read = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read' });
  await seedSlice(db, { name: 'notion', kind: 'mcp' }, { name: 'notion_all' });
  await store.setGrant(db, 'mac', read.id, true);

  const access = await store.loadClientAccess(db, 'mac');

  expect(access?.client.id).toBe('mac');
  expect(access?.granted.map((g) => [g.slice.name, g.account.kind])).toEqual([['gmail_work_read', 'gmail']]);
});

test('loadClientAccess with no grants returns an empty list, unknown client returns null', async () => {
  await seedClient(db, 'home-server');
  expect((await store.loadClientAccess(db, 'home-server'))?.granted).toEqual([]);
  expect(await store.loadClientAccess(db, 'nobody')).toBeNull();
});

test('updateSlice stores the tools cache and status', async () => {
  const slice = await seedSlice(db, { name: 'linear', kind: 'mcp' });
  await store.updateSlice(db, slice.id, { toolsCache: [{ name: 'list_issues', inputSchema: { type: 'object' } }], status: 'ok' });
  const loaded = await store.getSlice(db, slice.id);
  expect(loaded?.slice.toolsCache?.[0]?.name).toBe('list_issues');
  expect(loaded?.slice.status).toBe('ok');
});

test('oauth state can be taken once', async () => {
  const slice = await seedSlice(db, { name: 'gmail-me', kind: 'gmail' });
  await store.saveOAuthState(db, 'st', slice.id, 'ver', { scope: 'x' });
  expect(await store.takeOAuthState(db, 'st')).toEqual({ sliceId: slice.id, verifier: 'ver', extra: { scope: 'x' } });
  expect(await store.takeOAuthState(db, 'st')).toBeNull();
});

test('credentials round-trip through encryption and fail with the wrong key', () => {
  const sealed = encryptCredential({ type: 'apiKey', key: 'k-123' }, testEnv.masterKey);
  expect(sealed).not.toContain('k-123');
  expect(decryptCredential(sealed, testEnv.masterKey)).toEqual({ type: 'apiKey', key: 'k-123' });
  expect(() => decryptCredential(sealed, Buffer.alloc(32, 1))).toThrow();
});

test('client keys parse and verify against the stored hash', () => {
  const { key, hash } = newClientKey('mac');
  const parsed = parseClientKey(`Bearer ${key}`);
  expect(parsed?.clientId).toBe('mac');
  expect(hashMatches(parsed!.secret, hash)).toBe(true);
  expect(hashMatches('wrong', hash)).toBe(false);
  expect(parseClientKey('Bearer nope')).toBeNull();
});

test('pending proposals expire after 7 days; decide works only from pending', async () => {
  await seedClient(db, 'mac');
  const old = await store.insertProposal(db, { clientId: 'mac', agent: '', title: 'old', reason: '', changes: [] });
  const fresh = await store.insertProposal(db, { clientId: 'mac', agent: '', title: 'fresh', reason: '', changes: [] });
  await db.query(`update proposals set created_at = now() - interval '8 days' where id = $1`, [old.id]);

  expect(await store.countPending(db, 'mac')).toBe(1);
  expect((await store.listProposals(db, { status: 'decided' })).map((p) => [p.title, p.status])).toEqual([['old', 'expired']]);
  expect(await store.decideProposal(db, fresh.id, { status: 'rejected', note: 'no' })).toBe(true);
  expect(await store.decideProposal(db, fresh.id, { status: 'applied' })).toBe(false);
  expect(await store.getProposal(db, fresh.id)).toMatchObject({ status: 'rejected', note: 'no' });
  expect(await store.getProposal(db, 'not-a-uuid')).toBeNull();
});

test('transaction rolls back every write when the callback throws', async () => {
  await expect(
    db.transaction(async (tx) => {
      await store.createClient(tx, 'tmp', '', 'h');
      throw new Error('stop');
    }),
  ).rejects.toThrow('stop');
  expect(await store.loadClientAccess(db, 'tmp')).toBeNull();
});

test('client_oauth rows expire, take is single use, counts see only live rows', async () => {
  await store.oauthPut(db, 'code', 'c1', { clientId: 'x' }, 60);
  await store.oauthPut(db, 'code', 'old', { clientId: 'x' }, -1);
  expect(await store.oauthGet(db, 'code', 'old')).toBeNull();
  expect(await store.oauthTake(db, 'code', 'c1')).toEqual({ clientId: 'x' });
  expect(await store.oauthTake(db, 'code', 'c1')).toBeNull();
  await store.oauthPut(db, 'refresh', 'h1', { clientId: 'chatgpt-web' }, 60);
  await store.oauthPut(db, 'refresh', 'h2', { clientId: 'mac' }, 60);
  expect(await store.countRefreshTokens(db, 'chatgpt-web')).toBe(1);
  expect(await store.oauthCountSince(db, 'refresh', new Date(Date.now() - 60_000))).toBe(2);
});

test('accounts accept kind gdrive', async () => {
  const account = await store.createAccount(db, { name: 'gdrive-me', kind: 'gdrive', label: 'me@x.com', config: {} });
  expect(account.kind).toBe('gdrive');
});

test('the sheets migration adds list_sheets and read_sheet to gdrive read accesses that still have the old read tools', async () => {
  const drive = await store.createAccount(db, { name: 'gdrive-me', kind: 'gdrive', label: '', config: {} });
  const mail = await store.createAccount(db, { name: 'gmail-me', kind: 'gmail', label: '', config: {} });
  const base = { scope: '', methods: null, paths: null };
  await store.createSlice(db, { ...base, accountId: drive.id, name: 'gdrive_me_read', level: 'read', tools: ['search', 'list_folder', 'read'] });
  await store.createSlice(db, { ...base, accountId: drive.id, name: 'gdrive_me_write', level: 'write', tools: null });
  await store.createSlice(db, { ...base, accountId: drive.id, name: 'gdrive_me_custom', level: 'custom', tools: ['search'] });
  await store.createSlice(db, { ...base, accountId: mail.id, name: 'gmail_me_read', level: 'read', tools: ['search', 'list_folder', 'read'] });
  await db.query(readFileSync(join(import.meta.dirname, '../supabase/migrations/20261203000000_gdrive_sheets.sql'), 'utf8'));
  const tools = Object.fromEntries((await store.listSlices(db)).map(({ slice }) => [slice.name, slice.tools]));
  expect(tools).toEqual({
    gdrive_me_read: ['search', 'list_folder', 'read', 'list_sheets', 'read_sheet'],
    gdrive_me_write: null,
    gdrive_me_custom: ['search'],
    gmail_me_read: ['search', 'list_folder', 'read'],
  });
});
