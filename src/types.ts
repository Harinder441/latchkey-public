import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';

export type { CallToolResult, Tool };

export type AccountKind = 'mcp' | 'gmail' | 'gdrive' | 'http' | 'secret' | 'web';
export type SliceStatus = 'disconnected' | 'ok' | 'reconnect' | 'error';
export type Door = 'mcp' | 'proxy' | 'secret' | 'admin' | 'browser';
export type AccessLevel = 'read' | 'write' | 'secret' | 'custom';
export type ConfigAccess = 'none' | 'read' | 'propose';

export interface Account {
  id: string;
  name: string;
  kind: AccountKind;
  label: string;
  config: AccountConfig;
}

export interface AccountConfig {
  url?: string;
  baseUrl?: string;
  keyHeader?: string;
  keyQuery?: string;
}

export interface Slice {
  id: string;
  accountId: string;
  name: string;
  level: AccessLevel;
  scope: string;
  tools: string[] | null;
  methods: string[] | null;
  paths: string[] | null;
  blockedPaths: string[] | null;
  credentialEnc: string | null;
  toolsCache: Tool[] | null;
  status: SliceStatus;
  lastError: string | null;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
}

export type Credential =
  | { type: 'none' }
  | { type: 'bearer'; token: string }
  | { type: 'oauth'; accessToken: string; refreshToken?: string; expiresAt?: number; clientInfo?: unknown }
  | { type: 'apiKey'; key: string }
  | { type: 'secret'; value: string };

export interface Client {
  id: string;
  label: string;
  keyHash: string;
  configAccess: ConfigAccess;
  revokedAt: Date | null;
  lastSeenAt: Date | null;
}

export interface GrantedSlice {
  slice: Slice;
  account: Account;
}

export interface ClientAccess {
  client: Client;
  granted: GrantedSlice[];
}

export interface SliceCtx {
  account: Account;
  slice: Slice;
  credential: Credential;
  fetch: typeof fetch;
}

export interface Connector {
  listTools(ctx: SliceCtx): Promise<Tool[]>;
  callTool(ctx: SliceCtx, name: string, args: Record<string, unknown>): Promise<CallToolResult>;
}

export interface AuditEntry {
  clientId: string | null;
  sliceId: string | null;
  door: Door;
  action: string;
  ok: boolean;
  detail?: string;
}

export type ProposalStatus = 'pending' | 'applied' | 'rejected' | 'failed' | 'expired';

export type Change =
  | { op: 'account.create'; name: string; kind: AccountKind; label?: string; url?: string; baseUrl?: string; keyHeader?: string; keyQuery?: string }
  | { op: 'account.update'; account: string; rename?: string; label?: string; url?: string; baseUrl?: string; keyHeader?: string; keyQuery?: string }
  | { op: 'account.delete'; account: string }
  | { op: 'access.create'; account: string; name: string; level: 'read' | 'write' | 'custom'; tools?: string[] | null; methods?: string[] | null; paths?: string[] | null; blockedPaths?: string[] | null }
  | {
      op: 'access.update';
      access: string;
      rename?: string;
      level?: 'read' | 'write' | 'custom';
      tools?: string[] | null | { add?: string[]; remove?: string[] };
      methods?: string[] | null;
      paths?: string[] | null | { add?: string[]; remove?: string[] };
      blockedPaths?: string[] | null | { add?: string[]; remove?: string[] };
    }
  | { op: 'access.delete'; access: string }
  | { op: 'client.create'; id: string; label?: string; configAccess?: 'none' | 'read' }
  | { op: 'client.update'; client: string; label?: string; configAccess?: 'none' | 'read' }
  | { op: 'client.revoke'; client: string }
  | { op: 'grant.add' | 'grant.remove'; client: string; access: string };

export interface ApplyResult {
  op: Change['op'];
  name: string;
  needsConnect?: boolean;
}

export interface Proposal {
  id: string;
  clientId: string;
  agent: string;
  title: string;
  reason: string;
  changes: Change[];
  originalChanges: Change[] | null;
  status: ProposalStatus;
  note: string | null;
  error: string | null;
  results: ApplyResult[] | null;
  decidedAt: Date | null;
  decidedBy: string | null;
  createdAt: Date;
}
