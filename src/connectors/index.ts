import type { Deps } from '../app.js';
import { getSlice, updateSlice } from '../db.js';
import { freshCredential } from '../oauth/tokens.js';
import type { AccountKind, Connector, GrantedSlice, Tool } from '../types.js';
import { GDRIVE_TOOLS, gdriveConnector } from './gdrive.js';
import { GMAIL_TOOLS, gmailConnector } from './gmail.js';
import { mcpUpstream } from './mcp-upstream.js';

const connectors: Partial<Record<AccountKind, Connector>> = { mcp: mcpUpstream, gmail: gmailConnector, gdrive: gdriveConnector };

export const STATIC_TOOLS: Partial<Record<AccountKind, Tool[]>> = { gmail: GMAIL_TOOLS, gdrive: GDRIVE_TOOLS };

export function connectorFor(kind: AccountKind): Connector | null {
  return connectors[kind] ?? null;
}

export function cachedTools(granted: GrantedSlice): Tool[] {
  const tools = STATIC_TOOLS[granted.account.kind];
  if (tools) return tools;
  if (granted.account.kind === 'mcp') return granted.slice.toolsCache ?? [];
  return [];
}

export async function refreshToolsCache(deps: Deps, sliceId: string): Promise<Tool[]> {
  const granted = await getSlice(deps.db, sliceId);
  if (!granted) throw new Error(`slice ${sliceId} not found`);
  const connector = connectorFor(granted.account.kind);
  if (!connector) return [];
  const credential = await freshCredential(deps, granted);
  try {
    const tools = await connector.listTools({ ...granted, credential, fetch: deps.fetch });
    const preset = granted.slice.level === 'read' && granted.slice.tools === null ? { tools: readOnlyToolNames(tools) } : {};
    await updateSlice(deps.db, sliceId, { toolsCache: tools, ...preset, status: 'ok', lastError: null });
    return tools;
  } catch (error) {
    await updateSlice(deps.db, sliceId, { status: 'error', lastError: errorText(error) });
    throw error;
  }
}

export function readOnlyToolNames(tools: Tool[]): string[] {
  return tools.filter((tool) => tool.annotations?.readOnlyHint).map((tool) => tool.name);
}

export function errorText(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 300);
}
