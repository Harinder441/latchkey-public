import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport, StreamableHTTPError } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { sha256 } from '../crypto.js';
import type { CallToolResult, Connector, Credential, SliceCtx } from '../types.js';

const clients = new Map<string, Promise<Client>>();

export function bearerToken(credential: Credential): string | null {
  if (credential.type === 'none') return null;
  if (credential.type === 'bearer') return credential.token;
  if (credential.type === 'oauth') return credential.accessToken;
  throw new Error(`credential type ${credential.type} does not fit an mcp account`);
}

async function connect(ctx: SliceCtx): Promise<Client> {
  if (!ctx.account.config.url) throw new Error(`account ${ctx.account.name} has no MCP url`);
  const token = bearerToken(ctx.credential);
  const transport = new StreamableHTTPClientTransport(new URL(ctx.account.config.url), {
    fetch: ctx.fetch,
    requestInit: token ? { headers: { Authorization: `Bearer ${token}` } } : {},
  });
  const client = new Client({ name: 'latchkey', version: '1.0.0' });
  await client.connect(transport);
  return client;
}

async function withClient<T>(ctx: SliceCtx, use: (client: Client) => Promise<T>, retried = false): Promise<T> {
  const key = `${ctx.slice.id}:${sha256(JSON.stringify(ctx.credential))}`;
  const cached = clients.get(key);
  const pending = cached ?? connect(ctx);
  clients.set(key, pending);
  try {
    return await use(await pending);
  } catch (error) {
    clients.delete(key);
    // Only an expired upstream session (404 per the MCP spec) is safe to retry: the call never ran.
    if (cached && !retried && error instanceof StreamableHTTPError && error.code === 404) return withClient(ctx, use, true);
    throw error;
  }
}

export const mcpUpstream: Connector = {
  listTools: (ctx) => withClient(ctx, async (client) => (await client.listTools()).tools),
  callTool: (ctx, name, args) => withClient(ctx, async (client) => (await client.callTool({ name, arguments: args })) as CallToolResult),
};
