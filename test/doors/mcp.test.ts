import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import type { Hono } from 'hono';
import { beforeAll, beforeEach, expect, test } from 'vitest';
import { z } from 'zod';
import { refreshToolsCache } from '../../src/connectors/index.js';
import * as store from '../../src/db.js';
import type { Db } from '../../src/db.js';
import type { CallToolResult } from '../../src/types.js';
import { type FetchHandler, fakeFetch, seedClient, seedSlice, testApp, testDb } from '../helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

async function connectTo(app: Hono, key: string): Promise<Client> {
  const transport = new StreamableHTTPClientTransport(new URL('https://latchkey.test/mcp'), {
    fetch: async (url, init) => app.request(String(url), init),
    requestInit: { headers: { Authorization: `Bearer ${key}` } },
  });
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(transport);
  return client;
}

const fakeUpstreamUrl = 'https://upstream.test/mcp';

function fakeUpstream(seenAuth: Array<string | null>): FetchHandler {
  return async (url, init) => {
    if (!url.startsWith(fakeUpstreamUrl)) return new Response('unexpected', { status: 599 });
    const request = new Request(url, init);
    seenAuth.push(request.headers.get('authorization'));
    if (request.method !== 'POST') return new Response(null, { status: 405 });
    const server = new McpServer({ name: 'upstream', version: '1.0.0' });
    server.registerTool('echo', { inputSchema: { text: z.string() }, annotations: { readOnlyHint: true } }, async ({ text }) => ({
      content: [{ type: 'text', text: `echo:${text}` }],
    }));
    server.registerTool('delete_all', { inputSchema: {} }, async () => ({ content: [{ type: 'text', text: 'deleted' }] }));
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    return transport.handleRequest(request);
  };
}

const text = (result: unknown) => (result as CallToolResult).content.map((c) => (c.type === 'text' ? c.text : '')).join('');

test('401 with WWW-Authenticate for no key, a bad key and a revoked key', async () => {
  const key = await seedClient(db, 'mac');
  const { app } = testApp(db);
  const post = (auth?: string) => app.request('/mcp', { method: 'POST', headers: auth ? { Authorization: auth } : {}, body: '{}' });

  const none = await post();
  expect(none.status).toBe(401);
  expect(none.headers.get('www-authenticate')).toContain('resource_metadata=');
  expect((await post(`Bearer ${key.slice(0, -1)}x`)).status).toBe(401);
  await store.revokeClient(db, 'mac');
  expect((await post(`Bearer ${key}`)).status).toBe(401);
});

test('tools/list shows only granted, connected slices, prefixed, with the allowlist applied, without calling vendors', async () => {
  const key = await seedClient(db, 'mac');
  const gmailRead = await seedSlice(db, { name: 'gmail-work', kind: 'gmail', label: 'me@work.test' }, { name: 'gmail_work_read', tools: ['search', 'read'], credential: { type: 'oauth', accessToken: 'g' } });
  const linear = await seedSlice(db, { name: 'linear', kind: 'mcp', config: { url: fakeUpstreamUrl } }, { name: 'linear_all', credential: { type: 'none' } });
  await store.updateSlice(db, linear.id, { toolsCache: [{ name: 'list_issues', inputSchema: { type: 'object' } }] });
  await seedSlice(db, { name: 'notion', kind: 'mcp' }, { name: 'notion_all', credential: { type: 'none' } });
  await seedSlice(db, { name: 'gmail-me', kind: 'gmail' }, { name: 'gmail_me_all' });
  await store.setGrant(db, 'mac', gmailRead.id, true);
  await store.setGrant(db, 'mac', linear.id, true);
  const fetchFn = fakeFetch(() => new Response('no vendor call expected', { status: 599 }));
  const { app } = testApp(db, fetchFn);

  const client = await connectTo(app, key);
  const { tools } = await client.listTools();

  expect(tools.map((t) => t.name).sort()).toEqual(['gmail_work_read__read', 'gmail_work_read__search', 'linear_all__list_issues']);
  expect(tools.find((t) => t.name === 'gmail_work_read__search')?.description).toMatch(/^me@work\.test: Search mail/);
  expect(tools.find((t) => t.name === 'linear_all__list_issues')?.description).toBe('');
  expect(fetchFn.calls).toEqual([]);
});

test('tools/call on a filtered or non-granted tool is refused and audited', async () => {
  const key = await seedClient(db, 'mac');
  const read = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read', tools: ['search', 'read'], credential: { type: 'oauth', accessToken: 'g' } });
  await seedSlice(db, { name: 'gmail-me', kind: 'gmail' }, { name: 'gmail_me_all', credential: { type: 'oauth', accessToken: 'g2' } });
  await store.setGrant(db, 'mac', read.id, true);
  const fetchFn = fakeFetch(() => new Response('no vendor call expected', { status: 599 }));
  const { app } = testApp(db, fetchFn);
  const client = await connectTo(app, key);

  const send = await client.callTool({ name: 'gmail_work_read__send', arguments: { to: 'a@b.c', subject: 's', body: 'b' } });
  const other = await client.callTool({ name: 'gmail_me_all__search', arguments: { q: 'x' } });

  expect(send.isError).toBe(true);
  expect(other.isError).toBe(true);
  expect(fetchFn.calls).toEqual([]);
  const audit = await store.listAudit(db);
  expect(audit.map((a) => [a.action, a.ok, a.door])).toEqual([
    ['gmail_me_all__search', false, 'mcp'],
    ['gmail_work_read__send', false, 'mcp'],
  ]);
});

test('mcp-upstream: call is forwarded with the slice bearer, client key never leaves, one audit row', async () => {
  const key = await seedClient(db, 'mac');
  const slice = await seedSlice(db, { name: 'linear', kind: 'mcp', config: { url: fakeUpstreamUrl } }, { name: 'linear_read', tools: ['echo'], credential: { type: 'bearer', token: 'upstream-token' } });
  await store.setGrant(db, 'mac', slice.id, true);
  const seenAuth: Array<string | null> = [];
  const { app, deps } = testApp(db, fakeFetch(fakeUpstream(seenAuth)));

  const tools = await refreshToolsCache(deps, slice.id);
  expect(tools.map((t) => [t.name, t.annotations?.readOnlyHint ?? false])).toEqual([['echo', true], ['delete_all', false]]);

  const client = await connectTo(app, key);
  expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['linear_read__echo']);
  const result = await client.callTool({ name: 'linear_read__echo', arguments: { text: 'hi' } });
  const refused = await client.callTool({ name: 'linear_read__delete_all', arguments: {} });

  expect(text(result)).toBe('echo:hi');
  expect(refused.isError).toBe(true);
  expect(seenAuth.length).toBeGreaterThan(0);
  expect(seenAuth.every((h) => h === 'Bearer upstream-token')).toBe(true);
  const audit = await store.listAudit(db);
  expect(audit.map((a) => [a.action, a.ok])).toEqual([['linear_read__delete_all', false], ['linear_read__echo', true]]);
  expect((await store.getSlice(db, slice.id))?.slice.lastUsedAt).not.toBeNull();
});

test('upstream failure becomes an isError result, not a crash', async () => {
  const key = await seedClient(db, 'mac');
  const slice = await seedSlice(db, { name: 'flaky', kind: 'mcp', config: { url: fakeUpstreamUrl } }, { name: 'flaky_all', credential: { type: 'none' } });
  await store.updateSlice(db, slice.id, { toolsCache: [{ name: 'echo', inputSchema: { type: 'object' } }] });
  await store.setGrant(db, 'mac', slice.id, true);
  const { app } = testApp(db, fakeFetch(() => new Response('boom', { status: 500 })));
  const client = await connectTo(app, key);

  const result = await client.callTool({ name: 'flaky_all__echo', arguments: {} });

  expect(result.isError).toBe(true);
  const [row] = await store.listAudit(db);
  expect(row?.ok).toBe(false);
  expect(row?.detail).toBeTruthy();
});

test('gmail search and read call the Gmail API with the slice token', async () => {
  const key = await seedClient(db, 'mac');
  const slice = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read', tools: ['search', 'read'], credential: { type: 'oauth', accessToken: 'gmail-token' } });
  await store.setGrant(db, 'mac', slice.id, true);
  const headers = [{ name: 'From', value: 'a@x.com' }, { name: 'Subject', value: 'Hello' }, { name: 'Date', value: 'Mon' }];
  const body = Buffer.from('plain body').toString('base64url');
  const fetchFn = fakeFetch((url) => {
    if (url.includes('/messages?')) return Response.json({ messages: [{ id: 'm1' }] });
    if (url.includes('/messages/m1?format=metadata')) return Response.json({ id: 'm1', snippet: 'snip', payload: { headers } });
    if (url.includes('/messages/m1?format=full')) {
      return Response.json({ id: 'm1', threadId: 't1', payload: { mimeType: 'multipart/alternative', headers, parts: [{ mimeType: 'text/plain', body: { data: body } }] } });
    }
    return new Response('unexpected', { status: 599 });
  });
  const { app } = testApp(db, fetchFn);
  const client = await connectTo(app, key);

  const found = JSON.parse(text(await client.callTool({ name: 'gmail_work_read__search', arguments: { q: 'from:a', max: 100 } })));
  const read = JSON.parse(text(await client.callTool({ name: 'gmail_work_read__read', arguments: { id: 'm1' } })));

  expect(found).toEqual([{ id: 'm1', from: 'a@x.com', subject: 'Hello', date: 'Mon', snippet: 'snip' }]);
  expect(read.body).toBe('plain body');
  expect(fetchFn.calls[0]?.url).toContain('maxResults=25');
  expect(fetchFn.calls.every((call) => (call.init.headers as Record<string, string>).Authorization === 'Bearer gmail-token')).toBe(true);
});

test('gmail send builds a raw RFC 2822 message and rejects header injection', async () => {
  const key = await seedClient(db, 'mac');
  const slice = await seedSlice(db, { name: 'gmail-me', kind: 'gmail' }, { name: 'gmail_me_all', credential: { type: 'oauth', accessToken: 't' } });
  await store.setGrant(db, 'mac', slice.id, true);
  const fetchFn = fakeFetch(() => Response.json({ id: 'sent1' }));
  const { app } = testApp(db, fetchFn);
  const client = await connectTo(app, key);

  const sent = await client.callTool({ name: 'gmail_me_all__send', arguments: { to: 'b@y.com', subject: 'Hi', body: 'Body text' } });
  const injected = await client.callTool({ name: 'gmail_me_all__send', arguments: { to: 'b@y.com\r\nBcc: evil@z.com', subject: 'Hi', body: 'x' } });

  expect(JSON.parse(text(sent))).toEqual({ id: 'sent1' });
  const raw = Buffer.from(JSON.parse(String(fetchFn.calls[0]?.init.body)).raw, 'base64url').toString('utf8');
  expect(raw).toContain('To: b@y.com\r\n');
  expect(raw).toContain('\r\n\r\nBody text');
  expect(injected.isError).toBe(true);
  expect(fetchFn.calls).toHaveLength(1);
});

test('gmail archive, mark_read, star, label and trash change labels; a read access does not list them', async () => {
  const key = await seedClient(db, 'mac');
  const write = await seedSlice(db, { name: 'gmail-me', kind: 'gmail' }, { name: 'gmail_me_write', credential: { type: 'oauth', accessToken: 't' } });
  const read = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read', tools: ['search', 'read'], credential: { type: 'oauth', accessToken: 'r' } });
  await store.setGrant(db, 'mac', write.id, true);
  await store.setGrant(db, 'mac', read.id, true);
  const fetchFn = fakeFetch((url) => {
    if (url.endsWith('/labels')) return Response.json({ labels: [{ id: 'INBOX', name: 'INBOX', type: 'system' }, { id: 'Label_7', name: 'Receipts', type: 'user' }] });
    if (url.endsWith('/messages/batchModify')) return new Response(null, { status: 204 });
    if (url.endsWith('/trash')) return Response.json({ id: 'x' });
    return new Response('unexpected', { status: 599 });
  });
  const { app } = testApp(db, fetchFn);
  const client = await connectTo(app, key);
  const call = (tool: string, args: Record<string, unknown>) => client.callTool({ name: `gmail_me_write__${tool}`, arguments: args });
  const bodies = () => fetchFn.calls.filter((c) => c.url.endsWith('/batchModify')).map((c) => JSON.parse(String(c.init.body)));

  const names = (await client.listTools()).tools.map((t) => t.name);
  expect(names).toContain('gmail_me_write__trash');
  expect(names.filter((n) => n.startsWith('gmail_work_read__'))).toEqual(['gmail_work_read__search', 'gmail_work_read__read']);

  expect(JSON.parse(text(await call('archive', { ids: ['m1', 'm2'] })))).toEqual({ modified: 2 });
  await call('mark_read', { ids: ['m1'] });
  await call('mark_read', { ids: ['m1'], unread: true });
  await call('star', { ids: ['m1'] });
  await call('label', { ids: ['m1'], add: ['Receipts'], remove: ['INBOX'] });
  expect(bodies()).toEqual([
    { ids: ['m1', 'm2'], addLabelIds: [], removeLabelIds: ['INBOX'] },
    { ids: ['m1'], addLabelIds: [], removeLabelIds: ['UNREAD'] },
    { ids: ['m1'], addLabelIds: ['UNREAD'], removeLabelIds: [] },
    { ids: ['m1'], addLabelIds: ['STARRED'], removeLabelIds: [] },
    { ids: ['m1'], addLabelIds: ['Label_7'], removeLabelIds: ['INBOX'] },
  ]);
  expect(JSON.parse(text(await call('trash', { ids: ['m1', 'm/2'] })))).toEqual({ trashed: 2 });
  expect(fetchFn.calls.filter((c) => c.url.endsWith('/trash')).map((c) => c.url.split('/messages/')[1])).toEqual(['m1/trash', 'm%2F2/trash']);

  expect((await call('label', { ids: ['m1'], add: ['Nope'] })).isError).toBe(true);
  expect((await call('archive', { ids: [] })).isError).toBe(true);
  expect((await client.callTool({ name: 'gmail_work_read__archive', arguments: { ids: ['m1'] } })).isError).toBe(true);
});

test('a read mcp access with no tool list gets the read-only preset on refresh', async () => {
  const slice = await seedSlice(db, { name: 'linear', kind: 'mcp', config: { url: fakeUpstreamUrl } }, { name: 'linear_read', credential: { type: 'none' } });
  await store.updateSlice(db, slice.id, { level: 'read' });
  const { deps } = testApp(db, fakeFetch(fakeUpstream([])));

  await refreshToolsCache(deps, slice.id);

  expect((await store.getSlice(db, slice.id))?.slice.tools).toEqual(['echo']);
});
