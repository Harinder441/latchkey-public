import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Hono } from 'hono';
import { allowedTools, authenticate, splitToolName, toolName } from '../access.js';
import type { Deps } from '../app.js';
import { cachedTools, connectorFor, errorText } from '../connectors/index.js';
import { markSliceUsed, writeAudit } from '../db.js';
import { freshCredential } from '../oauth/tokens.js';
import { CONFIG_PREFIX, callConfigTool, configTools } from './config.js';
import type { CallToolResult, ClientAccess } from '../types.js';

export function mcpRoutes(deps: Deps): Hono {
  const routes = new Hono();
  routes.post('/', async (c) => {
    const access = await authenticate(deps, c.req.header('authorization'), { oauth: true });
    if (!access) return c.json({ error: 'unauthorized' }, 401, { 'WWW-Authenticate': `Bearer resource_metadata="${deps.env.publicUrl}/.well-known/oauth-protected-resource/mcp", scope="latchkey"` });
    const server = mcpServer(deps, access);
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    return transport.handleRequest(c.req.raw);
  });
  routes.all('/', (c) => c.json({ error: 'method not allowed' }, 405, { Allow: 'POST' }));
  return routes;
}

function mcpServer(deps: Deps, access: ClientAccess): Server {
  const server = new Server({ name: 'latchkey', version: '1.0.0' }, { capabilities: { tools: {} } });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      ...configTools(access),
      ...access.granted
        .filter((g) => g.slice.credentialEnc)
        .flatMap((g) =>
          allowedTools(g, cachedTools(g)).map((tool) => ({
            ...tool,
            name: toolName(g.slice.name, tool.name),
            description: [g.account.label, tool.description].filter(Boolean).join(': '),
          })),
        ),
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
    const { name, arguments: args = {} } = request.params;
    if (name.startsWith(CONFIG_PREFIX)) return callConfigTool(deps, access, name, args);
    const target = splitToolName(access, name);
    const connector = target && connectorFor(target.granted.account.kind);
    const listed = target && allowedTools(target.granted, cachedTools(target.granted)).some((tool) => tool.name === target.tool);
    if (!target || !connector || !listed) {
      await writeAudit(deps.db, { clientId: access.client.id, sliceId: target?.granted.slice.id ?? null, door: 'mcp', action: name, ok: false, detail: 'not granted' });
      return { isError: true, content: [{ type: 'text', text: `tool ${name} is not available to this client` }] };
    }
    const { granted, tool } = target;
    let result: CallToolResult;
    let failure: string | undefined;
    try {
      const credential = await freshCredential(deps, granted);
      result = await connector.callTool({ ...granted, credential, fetch: deps.fetch }, tool, args);
      if (result.isError) failure = 'tool returned an error';
    } catch (error) {
      failure = errorText(error);
      result = { isError: true, content: [{ type: 'text', text: failure }] };
    }
    await Promise.all([
      markSliceUsed(deps.db, granted.slice.id),
      writeAudit(deps.db, { clientId: access.client.id, sliceId: granted.slice.id, door: 'mcp', action: name, ok: !result.isError, ...(failure ? { detail: failure } : {}) }),
    ]);
    return result;
  });

  return server;
}
