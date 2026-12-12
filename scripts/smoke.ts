import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Deps } from '../src/app.js';
import { refreshToolsCache } from '../src/connectors/index.js';
import { encryptCredential, newClientKey } from '../src/crypto.js';
import * as store from '../src/db.js';
import type { Env } from '../src/env.js';
import type { Credential } from '../src/types.js';

const MCP_URL = 'https://mcp.deepwiki.com/mcp';
const HTTP_BASE = 'https://httpbin.org';
const CLIENT = 'smoke';

const baseUrl = (process.argv[2] ?? process.env.LATCHKEY_URL ?? '').replace(/\/$/, '');
if (!baseUrl || !process.env.DATABASE_URL || !process.env.MASTER_KEY) {
  console.error('usage: DATABASE_URL=… MASTER_KEY=… tsx scripts/smoke.ts <deployed url>');
  process.exit(2);
}
const masterKey = Buffer.from(process.env.MASTER_KEY, 'base64');
const db = store.postgresDb(process.env.DATABASE_URL);
const deps = { db, env: { masterKey } as Env, fetch } satisfies Deps;

let failed = 0;
async function check(name: string, run: () => Promise<string | boolean>): Promise<void> {
  const started = performance.now();
  let outcome: string | boolean;
  try {
    outcome = await run();
  } catch (error) {
    outcome = error instanceof Error ? error.message : String(error);
  }
  const ms = Math.round(performance.now() - started);
  if (outcome !== true) failed++;
  console.log(`${outcome === true ? 'PASS' : 'FAIL'}  ${name.padEnd(36)} ${String(ms).padStart(5)} ms${outcome === true ? '' : `  ${outcome}`}`);
}

async function cleanup(): Promise<void> {
  for (const account of await store.listAccounts(db)) if (account.name.startsWith('smoke-')) await store.deleteAccount(db, account.id);
  await store.deleteClient(db, CLIENT);
}

async function seed(accountName: string, kind: 'mcp' | 'http', config: Record<string, string>, sliceName: string, credential: Credential): Promise<string> {
  const account = await store.createAccount(db, { name: accountName, kind, label: 'smoke test', config });
  const slice = await store.createSlice(db, { accountId: account.id, name: sliceName, scope: '', tools: null, methods: null, paths: null });
  await store.updateSlice(db, slice.id, { credentialEnc: encryptCredential(credential, masterKey), status: 'ok' });
  await store.setGrant(db, CLIENT, slice.id, true);
  return slice.id;
}

await cleanup();
const { key, hash } = newClientKey(CLIENT);
await store.createClient(db, CLIENT, 'smoke test', hash);
const auth = { Authorization: `Bearer ${key}` };

try {
  const mcpSlice = await seed('smoke-mcp', 'mcp', { url: MCP_URL }, 'smoke_mcp', { type: 'none' });
  await seed('smoke-http', 'http', { baseUrl: HTTP_BASE }, 'smoke_http', { type: 'apiKey', key: 'smoke-upstream-key' });

  await check('refreshToolsCache (local → deepwiki)', async () => (await refreshToolsCache(deps, mcpSlice)).some((t) => t.name === 'read_wiki_structure') || 'read_wiki_structure missing');
  await check('GET /health', async () => (await fetch(`${baseUrl}/health`)).ok);
  await check('/mcp 401 without a key', async () => (await fetch(`${baseUrl}/mcp`, { method: 'POST', body: '{}' })).status === 401);

  const client = new Client({ name: 'latchkey-smoke', version: '1.0.0' });
  await check('/mcp initialize', async () => {
    await client.connect(new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), { requestInit: { headers: auth } }));
    return true;
  });
  await check('/mcp tools/list', async () => {
    const names = (await client.listTools()).tools.map((t) => t.name);
    return names.includes('smoke_mcp__read_wiki_structure') || `got ${names.join(', ')}`;
  });
  await check('/mcp tools/call read_wiki_structure', async () => {
    const result = await client.callTool({ name: 'smoke_mcp__read_wiki_structure', arguments: { repoName: 'modelcontextprotocol/typescript-sdk' } });
    return !result.isError || JSON.stringify(result.content).slice(0, 200);
  });
  await check('/mcp tools/call again (warm)', async () => {
    const result = await client.callTool({ name: 'smoke_mcp__read_wiki_structure', arguments: { repoName: 'honojs/hono' } });
    return !result.isError || JSON.stringify(result.content).slice(0, 200);
  });

  await check('/proxy GET injects key, hides client key', async () => {
    const response = await fetch(`${baseUrl}/proxy/smoke_http/get?probe=1`, { headers: auth });
    if (!response.ok) return `status ${response.status}`;
    const echoed = (await response.json()) as { headers: Record<string, string>; args: Record<string, string> };
    const sent = JSON.stringify(echoed.headers);
    if (echoed.headers.Authorization !== 'Bearer smoke-upstream-key') return 'upstream key not injected';
    if (sent.includes('lk_')) return 'client key leaked upstream';
    return echoed.args.probe === '1' || 'query string lost';
  });
  await check('/proxy POST refused on read slice', async () => (await fetch(`${baseUrl}/proxy/smoke_http/post`, { method: 'POST', headers: auth, body: '{}' })).status === 403);
  await check('/proxy unknown slice 404', async () => (await fetch(`${baseUrl}/proxy/smoke_nope/get`, { headers: auth })).status === 404);
  await check('audit rows written', async () => {
    const rows = (await store.listAudit(db, 50)).filter((a) => a.clientId === CLIENT);
    return rows.length >= 4 || `only ${rows.length} rows`;
  });
} finally {
  await cleanup();
}

console.log(failed ? `\n${failed} check(s) failed` : '\nall checks passed');
process.exit(failed ? 1 : 0);
