import { beforeAll, beforeEach, expect, test } from 'vitest';
import * as store from '../../src/db.js';
import type { Db } from '../../src/db.js';
import { fakeFetch, seedClient, seedSlice, testApp, testDb } from '../helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

async function httpSlice(config: Record<string, string>, slice: { methods?: string[]; paths?: string[] } = {}) {
  const row = await seedSlice(db, { name: 'api', kind: 'http', config: { baseUrl: 'https://api.test/v1', ...config } }, { name: 'api_read', ...slice, credential: { type: 'apiKey', key: 'real-key' } });
  await store.setGrant(db, 'mac', row.id, true);
  return row;
}

test('proxy GET forwards with the injected key and without the client auth or cookie', async () => {
  const key = await seedClient(db, 'mac');
  await httpSlice({ keyHeader: 'x-api-key' });
  const fetchFn = fakeFetch(() => new Response('{"ok":1}', { status: 200, headers: { 'set-cookie': 'a=b', 'content-type': 'application/json', 'content-encoding': 'gzip' } }));
  const { app } = testApp(db, fetchFn);

  const res = await app.request('/proxy/api_read/users/42?x=1', { headers: { Authorization: `Bearer ${key}`, Cookie: 'c=d', Accept: 'application/json' } });

  expect(res.status).toBe(200);
  expect(await res.text()).toBe('{"ok":1}');
  expect(res.headers.get('set-cookie')).toBeNull();
  expect(res.headers.get('content-encoding')).toBeNull();
  const [call] = fetchFn.calls;
  expect(String(call?.url)).toBe('https://api.test/v1/users/42?x=1');
  const sent = new Headers(call?.init.headers);
  expect(sent.get('x-api-key')).toBe('real-key');
  expect(sent.get('authorization')).toBeNull();
  expect(sent.get('cookie')).toBeNull();
  expect(sent.get('accept')).toBe('application/json');
  expect((await store.listAudit(db)).map((a) => [a.door, a.action, a.ok, a.detail])).toEqual([['proxy', 'GET /users/42', true, '200']]);
});

test('proxy refuses POST on a read slice and paths outside the allowlist, without calling upstream', async () => {
  const key = await seedClient(db, 'mac');
  await httpSlice({}, { paths: ['/users'] });
  const fetchFn = fakeFetch(() => new Response('should not be called', { status: 599 }));
  const { app } = testApp(db, fetchFn);
  const auth = { Authorization: `Bearer ${key}` };

  expect((await app.request('/proxy/api_read/users', { method: 'POST', headers: auth, body: '{}' })).status).toBe(403);
  expect((await app.request('/proxy/api_read/admin', { headers: auth })).status).toBe(403);
  expect(fetchFn.calls).toEqual([]);
  expect((await store.listAudit(db)).map((a) => a.ok)).toEqual([false, false]);
});

test('proxy sends a bearer by default, a query key when configured, and POST with body when allowed', async () => {
  const key = await seedClient(db, 'mac');
  const bearer = await seedSlice(db, { name: 'b', kind: 'http', config: { baseUrl: 'https://b.test' } }, { name: 'b_rw', methods: ['GET', 'POST'], credential: { type: 'bearer', token: 'tok' } });
  const query = await seedSlice(db, { name: 'q', kind: 'http', config: { baseUrl: 'https://q.test', keyQuery: 'api_key' } }, { name: 'q_read', credential: { type: 'apiKey', key: 'qk' } });
  await store.setGrant(db, 'mac', bearer.id, true);
  await store.setGrant(db, 'mac', query.id, true);
  const fetchFn = fakeFetch(() => new Response('ok'));
  const { app } = testApp(db, fetchFn);

  await app.request('/proxy/b_rw/items', { method: 'POST', headers: { Authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: '{"a":1}' });
  await app.request('/proxy/q_read/x', { headers: { Authorization: `Bearer ${key}` } });

  expect(new Headers(fetchFn.calls[0]?.init.headers).get('authorization')).toBe('Bearer tok');
  expect(new TextDecoder().decode(fetchFn.calls[0]?.init.body as ArrayBuffer)).toBe('{"a":1}');
  expect(String(fetchFn.calls[1]?.url)).toBe('https://q.test/x?api_key=qk');
  expect(new Headers(fetchFn.calls[1]?.init.headers).get('authorization')).toBeNull();
});

test('proxy: 401 without a key, 403 for an existing slice not granted, 404 for an unknown slice', async () => {
  const key = await seedClient(db, 'mac');
  await seedSlice(db, { name: 'other', kind: 'http', config: { baseUrl: 'https://o.test' } }, { name: 'other_read' });
  const { app } = testApp(db);
  const auth = { Authorization: `Bearer ${key}` };

  expect((await app.request('/proxy/other_read/x')).status).toBe(401);
  expect((await app.request('/proxy/other_read/x', { headers: auth })).status).toBe(403);
  expect((await app.request('/proxy/nope/x', { headers: auth })).status).toBe(404);
});

test('secret door returns the value only for granted secret slices, no-store, audited', async () => {
  const key = await seedClient(db, 'mac');
  const secret = await seedSlice(db, { name: 'db', kind: 'secret' }, { name: 'db_uri', credential: { type: 'secret', value: 'postgres://x' } });
  const api = await seedSlice(db, { name: 'api', kind: 'http' }, { name: 'api_read', credential: { type: 'apiKey', key: 'k' } });
  await seedSlice(db, { name: 'ssh', kind: 'secret' }, { name: 'ssh_key', credential: { type: 'secret', value: 'nope' } });
  await store.setGrant(db, 'mac', secret.id, true);
  await store.setGrant(db, 'mac', api.id, true);
  const { app } = testApp(db);
  const auth = { Authorization: `Bearer ${key}` };

  const ok = await app.request('/secret/db_uri', { headers: auth });
  expect(ok.status).toBe(200);
  expect(await ok.json()).toEqual({ value: 'postgres://x' });
  expect(ok.headers.get('cache-control')).toBe('no-store');
  expect((await app.request('/secret/api_read', { headers: auth })).status).toBe(403);
  expect((await app.request('/secret/ssh_key', { headers: auth })).status).toBe(403);
  expect((await app.request('/secret/db_uri')).status).toBe(401);

  const audit = await store.listAudit(db);
  expect(audit.map((a) => [a.door, a.action, a.ok])).toEqual([
    ['secret', 'checkout', false],
    ['secret', 'checkout', false],
    ['secret', 'checkout', true],
  ]);
  expect(audit.some((a) => a.detail?.includes('postgres://x'))).toBe(false);
});

test('proxy refuses an encoded slice name so the target host cannot be shifted', async () => {
  const key = await seedClient(db, 'mac');
  await httpSlice({});
  const fetchFn = fakeFetch(() => new Response('should not be called', { status: 599 }));
  const { app } = testApp(db, fetchFn);

  const res = await app.request('/proxy/%61pi_read/steal', { headers: { Authorization: `Bearer ${key}` } });

  expect(res.status).toBe(400);
  expect(fetchFn.calls).toEqual([]);
});

test('proxy never returns the injected query key in response headers and drops client forwarding headers', async () => {
  const key = await seedClient(db, 'mac');
  await httpSlice({ keyQuery: 'api_key' });
  const fetchFn = fakeFetch(() => new Response(null, { status: 301, headers: { location: 'https://api.test/v1/x/?api_key=real-key', 'x-trace': 'abc' } }));
  const { app } = testApp(db, fetchFn);

  const res = await app.request('/proxy/api_read/x', { headers: { Authorization: `Bearer ${key}`, 'X-Forwarded-For': '1.2.3.4', 'X-Vercel-Id': 'v' } });

  expect(res.status).toBe(301);
  expect(res.headers.get('location')).toBeNull();
  expect(res.headers.get('x-trace')).toBe('abc');
  const sent = new Headers(fetchFn.calls[0]?.init.headers);
  expect(sent.get('x-forwarded-for')).toBeNull();
  expect(sent.get('x-vercel-id')).toBeNull();
});
