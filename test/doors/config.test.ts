import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Hono } from 'hono';
import { beforeAll, beforeEach, expect, test } from 'vitest';
import * as store from '../../src/db.js';
import type { Db } from '../../src/db.js';
import type { CallToolResult } from '../../src/types.js';
import { seedClient, seedSlice, testApp, testDb } from '../helpers.js';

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

const text = (result: unknown) => (result as CallToolResult).content.map((c) => (c.type === 'text' ? c.text : '')).join('');
const grantProposal = { title: 'Let mac read work mail', reason: 'triage', agent: 'Claude Code', changes: [{ op: 'grant.add', client: 'mac', access: 'gmail_work_read' }] };

async function setup(configAccess: 'none' | 'read' | 'propose', id = 'mac') {
  const key = await seedClient(db, id);
  await store.setClientConfigAccess(db, id, configAccess);
  return connectTo(testApp(db).app, key);
}

beforeEach(async () => {
  await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read', tools: ['search', 'read'], credential: { type: 'oauth', accessToken: 'g-token' } });
});

test('a none client sees no config tools and cannot call them', async () => {
  const client = await setup('none');
  expect((await client.listTools()).tools).toEqual([]);
  const result = await client.callTool({ name: 'latchkey__list_config', arguments: {} });
  expect(result.isError).toBe(true);
  expect((await store.listAudit(db))[0]).toMatchObject({ action: 'latchkey__list_config', ok: false, detail: 'not granted' });
});

test('a read client lists config and status but cannot propose', async () => {
  const client = await setup('read');
  expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['latchkey__list_config', 'latchkey__proposal_status']);
  const config = JSON.parse(text(await client.callTool({ name: 'latchkey__list_config', arguments: {} })));
  expect(config.you).toBe('mac');
  expect(config.accounts[0].accesses[0]).toMatchObject({ name: 'gmail_work_read', level: 'custom', tools: ['search', 'read'] });
  const refused = await client.callTool({ name: 'latchkey__propose_change', arguments: grantProposal });
  expect(refused.isError).toBe(true);
  expect(await store.listProposals(db)).toEqual([]);
});

test('list_config output carries no secret columns', async () => {
  const client = await setup('read');
  const raw = text(await client.callTool({ name: 'latchkey__list_config', arguments: {} }));
  for (const word of ['credential', 'key_hash', 'keyHash', 'last_error', 'g-token']) expect(raw).not.toContain(word);
});

test('a propose client creates a pending proposal and gets a review link; status shows it', async () => {
  const client = await setup('propose');
  expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['latchkey__list_config', 'latchkey__propose_change', 'latchkey__proposal_status']);
  const out = JSON.parse(text(await client.callTool({ name: 'latchkey__propose_change', arguments: grantProposal })));
  expect(out).toMatchObject({ status: 'pending', reviewUrl: `https://latchkey.test/admin/approvals/${out.id}`, summary: ['Give access: mac can use gmail_work_read'] });
  const [stored] = await store.listProposals(db, { status: 'pending' });
  expect(stored).toMatchObject({ id: out.id, clientId: 'mac', agent: 'Claude Code', changes: grantProposal.changes });
  const status = JSON.parse(text(await client.callTool({ name: 'latchkey__proposal_status', arguments: { id: out.id } })));
  expect(status).toMatchObject({ id: out.id, status: 'pending', needsConnect: [] });
  expect((await store.listAudit(db, { q: 'propose' }))[0]).toMatchObject({ ok: true, detail: out.id });
});

test('invalid and secret-carrying proposals are refused with every error, values never echoed or stored', async () => {
  const client = await setup('propose');
  const secret = 'ghp_1234567890abcdefABCDEF';
  const leaked = await client.callTool({ name: 'latchkey__propose_change', arguments: { ...grantProposal, reason: `use ${secret}` } });
  expect(leaked.isError).toBe(true);
  expect(text(leaked)).toContain('reason: looks like a key');
  expect(text(leaked)).not.toContain(secret);
  const bad = await client.callTool({
    name: 'latchkey__propose_change',
    arguments: { ...grantProposal, changes: [{ op: 'grant.add', client: 'nobody', access: 'gmail_work_read' }, { op: 'client.revoke', client: 'ghost' }] },
  });
  expect(text(bad)).toContain('client nobody does not exist');
  expect(text(bad)).toContain('client ghost does not exist');
  expect(await store.listProposals(db)).toEqual([]);
  const audit = await store.listAudit(db, { q: 'propose' });
  expect(audit.map((a) => a.detail)).toEqual(['refused: changes[0] (grant.add), changes[1] (client.revoke)', 'refused: reason']);
  expect(JSON.stringify(audit)).not.toContain(secret);
});

test('the 11th pending proposal is refused', async () => {
  const client = await setup('propose');
  for (let i = 0; i < 10; i++) await store.insertProposal(db, { clientId: 'mac', agent: '', title: `p${i}`, reason: '', changes: [] });
  const result = await client.callTool({ name: 'latchkey__propose_change', arguments: grantProposal });
  expect(result.isError).toBe(true);
  expect(text(result)).toContain('wait for the owner');
});

test('proposal_status shows only the caller\'s own proposals', async () => {
  await seedClient(db, 'other');
  const theirs = await store.insertProposal(db, { clientId: 'other', agent: '', title: 'theirs', reason: '', changes: [] });
  const client = await setup('read');
  const mine = await store.insertProposal(db, { clientId: 'mac', agent: '', title: 'mine', reason: '', changes: [] });
  await store.decideProposal(db, mine.id, { status: 'applied', results: [{ op: 'client.create', name: 'ci' }, { op: 'access.create', name: 'x_read', needsConnect: true }] });
  const list = JSON.parse(text(await client.callTool({ name: 'latchkey__proposal_status', arguments: {} })));
  expect(list.map((p: { title: string }) => p.title)).toEqual(['mine']);
  expect(list[0].needsConnect).toEqual(['x_read']);
  expect(list[0].results[0].note).toBe('created client ci: the owner has the key');
  expect((await client.callTool({ name: 'latchkey__proposal_status', arguments: { id: theirs.id } })).isError).toBe(true);
});
