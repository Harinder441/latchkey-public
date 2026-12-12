import { z } from 'zod';
import { BLOCKED_PATH, parseWebEntry } from './access.js';
import type { Deps } from './app.js';
import { STATIC_TOOLS, readOnlyToolNames } from './connectors/index.js';
import { newClientKey, sha256 } from './crypto.js';
import * as store from './db.js';
import type { ConfigSnapshot } from './db.js';
import { googleScopes } from './oauth/google.js';
import type { AccessLevel, Account, AccountKind, ApplyResult, Change, Slice, Tool } from './types.js';

export const MAX_CHANGES = 20;
export const MAX_PENDING = 10;

export interface DiffLine {
  sign: '+' | '-' | ' ';
  key: string;
  value: string;
}

export interface Risk {
  level: 'info' | 'warn' | 'stop';
  text: string;
}

const READ_METHODS = ['GET', 'HEAD'];
const ALL_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
const staticToolNames = (kind: AccountKind | undefined) => (kind ? STATIC_TOOLS[kind]?.map((tool) => tool.name) : undefined);
const writeAction = (kind: AccountKind | undefined) => (kind === 'gmail' ? 'send email' : kind === 'gdrive' ? 'create and edit Google Docs and Sheets' : 'change data');

export const KIND_LABEL: Record<AccountKind, string> = { gmail: 'Gmail', gdrive: 'Google Drive', mcp: 'MCP server', http: 'API key', secret: 'Secret', web: 'Web site' };
export const LEVEL_LABEL: Record<AccessLevel, string> = { read: 'Read only', write: 'Read & write', secret: 'Secret value', custom: 'Custom' };

const TITLES: Record<Change['op'], string> = {
  'account.create': 'New account',
  'account.update': 'Change account',
  'account.delete': 'Delete account',
  'access.create': 'New access',
  'access.update': 'Change access',
  'access.delete': 'Delete access',
  'client.create': 'New client',
  'client.update': 'Change client',
  'client.revoke': 'Revoke client',
  'grant.add': 'Give access',
  'grant.remove': 'Take access away',
};

// ---- secret guard -------------------------------------------------------------------------------

const SECRET_FIELD = /^(token|key|secret|password|passwd|value|credentials?|authorization|cookie|bearer|api_?key|access_?token|refresh_?token|client_?secret|private_?key)$/i;
const SECRET_VALUE = [
  /\bsk-[A-Za-z0-9_-]{10,}/,
  /\bsk_live_[A-Za-z0-9]{10,}/,
  /\bghp_[A-Za-z0-9]{10,}/,
  /\bgithub_pat_[A-Za-z0-9_]{10,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{8,}/,
  /\bAIza[0-9A-Za-z_-]{10,}/,
  /\bya29\.[0-9A-Za-z_-]{10,}/,
  /\blk_[A-Za-z0-9_-]{10,}/,
  /-----BEGIN/,
  /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\./,
  /\w+:\/\/[^/\s]*:[^/\s]*@/,
];

function entropy(text: string): number {
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / text.length) * Math.log2(n / text.length);
  return bits;
}

// Digits + few separators keep tool names and paths (entropy ~3.6-4.0) from tripping the entropy rule.
function looksRandom(run: string): boolean {
  const digits = run.replace(/\D/g, '').length;
  const separators = run.replace(/[^-_/+=]/g, '').length;
  return entropy(run) > 3.5 && digits >= 2 && separators / run.length < 0.1;
}

function secretPaths(value: unknown, path: string, found: string[]): void {
  if (typeof value === 'string') {
    if (SECRET_VALUE.some((pattern) => pattern.test(value)) || (value.match(/[A-Za-z0-9+/_=-]{32,}/g) ?? []).some(looksRandom)) found.push(path || '(value)');
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => secretPaths(item, `${path}[${i}]`, found));
  } else if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      const at = path ? `${path}.${key}` : key;
      if (SECRET_FIELD.test(key)) found.push(at);
      else secretPaths(item, at, found);
    }
  }
}

export function findSecrets(value: unknown, path = ''): string[] {
  const found: string[] = [];
  secretPaths(value, path, found);
  return found;
}

export function findSecret(value: unknown, path = ''): string | null {
  return findSecrets(value, path)[0] ?? null;
}

export function secretError(path: string): string {
  return `${path}: looks like a key, token or password. Proposals can't carry secrets; the owner pastes them in the app.`;
}

// ---- schema -------------------------------------------------------------------------------------

const accountName = z.string().regex(/^[a-z0-9][a-z0-9-]{0,39}$/, 'must be 1-40 chars of a-z, 0-9, - (starting with a letter or digit)');
const accessName = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_]{0,39}$/, 'must be 1-40 chars of a-z, 0-9, _ (starting with a letter or digit)')
  .refine((name) => name !== 'latchkey' && !name.startsWith('latchkey__'), 'latchkey and latchkey__* are reserved');
const clientId = z.string().regex(/^[a-z0-9-]{1,40}$/, 'must be 1-40 chars of a-z, 0-9, -');
const label = z.string().max(100);
const keyName = z.string().regex(/^[A-Za-z0-9-]{1,64}$/, 'must be a header or query parameter name (A-Z, a-z, 0-9, -)');
const url = z.string().max(500);
const toolName = z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/, 'must be a tool name');
const toolList = z.array(toolName).max(500);
const noDotSegments = (path: string) => !/(^|\/)\.\.?(\/|$)/.test(path);
const pathItem = z.string().max(200).regex(BLOCKED_PATH, 'must start with / and have no spaces, ?, # or *').refine(noDotSegments, 'must not contain . or .. segments');
const pathOrSite = z.string().max(200).regex(/^[^\s?#]+$/, 'must have no spaces, ? or #').refine(noDotSegments, 'must not contain . or .. segments');
const pathList = z.array(pathItem).max(100);
const pathOrSiteList = z.array(pathOrSite).max(100);
const editList = <T extends z.ZodType>(item: T) => z.strictObject({ add: z.array(item).max(500).optional(), remove: z.array(item).max(500).optional() });
const level = z.enum(['read', 'write', 'custom']);
const configAccess = z.enum(['none', 'read']);

const changeSchema = z.discriminatedUnion('op', [
  z.strictObject({
    op: z.literal('account.create'),
    name: accountName,
    kind: z.enum(['gmail', 'gdrive', 'mcp', 'http', 'secret', 'web']),
    label: label.optional(),
    url: url.optional(),
    baseUrl: url.optional(),
    keyHeader: keyName.optional(),
    keyQuery: keyName.optional(),
  }),
  z.strictObject({
    op: z.literal('account.update'),
    account: accountName,
    rename: accountName.optional(),
    label: label.optional(),
    url: url.optional(),
    baseUrl: url.optional(),
    keyHeader: keyName.optional(),
    keyQuery: keyName.optional(),
  }),
  z.strictObject({ op: z.literal('account.delete'), account: accountName }),
  z.strictObject({
    op: z.literal('access.create'),
    account: accountName,
    name: accessName,
    level,
    tools: toolList.nullable().optional(),
    methods: z.array(z.enum(ALL_METHODS)).max(6).nullable().optional(),
    paths: pathOrSiteList.nullable().optional(),
    blockedPaths: pathList.nullable().optional(),
  }),
  z.strictObject({
    op: z.literal('access.update'),
    access: accessName,
    rename: accessName.optional(),
    level: level.optional(),
    tools: z.union([toolList, z.null(), editList(toolName)]).optional(),
    methods: z.array(z.enum(ALL_METHODS)).max(6).nullable().optional(),
    paths: z.union([pathOrSiteList, z.null(), editList(pathOrSite)]).optional(),
    blockedPaths: z.union([pathList, z.null(), editList(pathItem)]).optional(),
  }),
  z.strictObject({ op: z.literal('access.delete'), access: accessName }),
  z.strictObject({ op: z.literal('client.create'), id: clientId, label: label.optional(), configAccess: configAccess.optional() }),
  z.strictObject({ op: z.literal('client.update'), client: clientId, label: label.optional(), configAccess: configAccess.optional() }),
  z.strictObject({ op: z.literal('client.revoke'), client: clientId }),
  z.strictObject({ op: z.literal('grant.add'), client: clientId, access: accessName }),
  z.strictObject({ op: z.literal('grant.remove'), client: clientId, access: accessName }),
]);

const changesSchema = z.array(changeSchema).min(1, 'give at least one change').max(MAX_CHANGES, `at most ${MAX_CHANGES} changes per proposal`);

function issuePath(path: PropertyKey[]): string {
  return path.reduce<string>((out, part) => (typeof part === 'number' ? `${out}[${part}]` : `${out}.${String(part)}`), 'changes');
}

function urlError(value: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return 'is not a URL';
  }
  if (parsed.protocol !== 'https:') return 'must be https';
  if (parsed.username || parsed.password) return 'must not contain a user name or password';
  if (value.includes('?') || value.includes('#')) return 'must not contain a query or fragment';
  return null;
}

// ---- access shape (shared by validate, describe and apply) --------------------------------------

type AccessChange = Extract<Change, { op: 'access.create' | 'access.update' }>;
type AccessShape = Pick<Slice, 'level' | 'scope' | 'tools' | 'methods' | 'paths' | 'blockedPaths'>;

function editItems(base: string[] | null, edit: { add?: string[]; remove?: string[] }, field: string): string[] | null {
  if (base === null && edit.remove?.length) throw new Error(`${field} is "all" today; give the full list instead of remove`);
  if (base === null) return null;
  const removed = new Set(edit.remove ?? []);
  return [...new Set([...base.filter((item) => !removed.has(item)), ...(edit.add ?? [])])];
}

function nextAccess(kind: AccountKind | undefined, current: AccessShape | null, change: AccessChange, cache: Tool[] | null): AccessShape {
  const shape: AccessShape = current
    ? { level: current.level, scope: current.scope, tools: current.tools, methods: current.methods, paths: current.paths, blockedPaths: current.blockedPaths }
    : { level: 'custom', scope: '', tools: null, methods: null, paths: null, blockedPaths: null };
  if (kind === 'secret') return { ...shape, level: 'secret' };
  if (kind === 'web') {
    if (change.paths !== undefined) shape.paths = change.paths === null || Array.isArray(change.paths) ? change.paths : editItems(shape.paths ?? [], change.paths, 'paths');
    if (change.blockedPaths !== undefined)
      shape.blockedPaths = change.blockedPaths === null || Array.isArray(change.blockedPaths) ? change.blockedPaths : editItems(shape.blockedPaths ?? [], change.blockedPaths, 'blockedPaths');
    return shape;
  }
  if (change.level && (!current || change.level !== current.level)) {
    shape.level = change.level;
    const google = kind ? googleScopes(kind) : null;
    if (google && change.level === 'read') Object.assign(shape, { scope: google.scopes.read, tools: [...google.readTools] });
    if (google && change.level === 'write') Object.assign(shape, { scope: google.scopes.write, tools: null });
    if (kind === 'http' && change.level === 'read') shape.methods = [...READ_METHODS];
    if (kind === 'http' && change.level === 'write') shape.methods = [...ALL_METHODS];
    if (kind === 'mcp' && change.level === 'read') shape.tools = cache ? readOnlyToolNames(cache) : null;
    if (kind === 'mcp' && change.level === 'write') shape.tools = null;
  }
  const allTools = staticToolNames(kind) ?? cache?.map((tool) => tool.name) ?? null;
  if (change.tools !== undefined) shape.tools = change.tools === null || Array.isArray(change.tools) ? change.tools : editItems(shape.tools ?? allTools, change.tools, 'tools');
  if (change.methods !== undefined) shape.methods = change.methods;
  if (change.paths !== undefined) shape.paths = change.paths === null || Array.isArray(change.paths) ? change.paths : editItems(shape.paths, change.paths, 'paths');
  return shape;
}

// ---- validation ---------------------------------------------------------------------------------

interface SimAccount {
  kind: AccountKind;
}
interface SimAccess extends AccessShape {
  account: string;
  cache: Tool[] | null;
}

function simulate(snapshot: ConfigSnapshot) {
  const accountNames = new Map(snapshot.accounts.map((a) => [a.id, a.name]));
  const sliceNames = new Map(snapshot.slices.map((s) => [s.id, s.name]));
  return {
    accounts: new Map<string, SimAccount>(snapshot.accounts.map((a) => [a.name, { kind: a.kind }])),
    accesses: new Map<string, SimAccess>(
      snapshot.slices.map((s) => [s.name, { account: accountNames.get(s.accountId) ?? '', level: s.level, scope: s.scope, tools: s.tools, methods: s.methods, paths: s.paths, blockedPaths: s.blockedPaths, cache: s.toolsCache }]),
    ),
    clients: new Map(snapshot.clients.map((c) => [c.id, { revoked: c.revokedAt !== null }])),
    grants: new Set(snapshot.grants.map((g) => `${g.clientId}|${sliceNames.get(g.sliceId)}`)),
  };
}

const KIND_FIELDS: Record<AccountKind, string[]> = { gmail: [], gdrive: [], mcp: ['url'], http: ['baseUrl', 'keyHeader', 'keyQuery'], secret: [], web: [] };

export function validateChanges(snapshot: ConfigSnapshot, input: unknown): { ok: true; changes: Change[] } | { ok: false; errors: string[] } {
  const secrets = findSecrets(input, 'changes');
  if (secrets.length) return { ok: false, errors: secrets.map(secretError) };
  const parsed = changesSchema.safeParse(input);
  if (!parsed.success) return { ok: false, errors: parsed.error.issues.map((issue) => `${issuePath(issue.path)}: ${issue.message}`) };

  const changes = parsed.data as Change[];
  const sim = simulate(snapshot);
  const errors: string[] = [];
  const renamedAccounts = new Set<string>();
  const renamedAccesses = new Set<string>();
  changes.forEach((change, i) => {
    const fail = (text: string) => errors.push(`changes[${i}] (${change.op}): ${text}`);
    const renamedHere = (noun: string, name: string) => (fail(`${noun} ${name} is a new name from this proposal; change it in a separate proposal`), null);
    const account = (name: string) =>
      renamedAccounts.has(name) ? renamedHere('account', name) : (sim.accounts.get(name) ?? (fail(`account ${name} does not exist`), null));
    const access = (name: string) =>
      renamedAccesses.has(name) ? renamedHere('access', name) : (sim.accesses.get(name) ?? (fail(`access ${name} does not exist`), null));
    const rename = <T>(map: Map<string, T>, renamed: Set<string>, noun: string, from: string, to: string) => {
      if (map.has(to)) return fail(`${noun} ${to} already exists`);
      map.set(to, map.get(from)!);
      map.delete(from);
      renamed.add(to);
    };
    const client = (id: string) => {
      const found = sim.clients.get(id);
      if (!found) fail(`client ${id} does not exist`);
      else if (found.revoked) fail(`client ${id} is revoked`);
      return found && !found.revoked ? found : null;
    };
    const checkKindFields = (kind: AccountKind, fields: Record<string, unknown>) => {
      for (const field of ['url', 'baseUrl', 'keyHeader', 'keyQuery']) {
        if (fields[field] !== undefined && !KIND_FIELDS[kind].includes(field)) fail(`${field} does not apply to a ${kind} account`);
      }
      for (const field of ['url', 'baseUrl']) {
        const problem = typeof fields[field] === 'string' ? urlError(fields[field]) : null;
        if (problem) fail(`${field} ${problem}`);
      }
      if (fields.keyHeader !== undefined && fields.keyQuery !== undefined) fail('give keyHeader or keyQuery, not both');
    };
    const checkAccess = (kind: AccountKind, accountName: string, current: SimAccess | null, change: AccessChange): AccessShape | null => {
      if (change.tools !== undefined && !STATIC_TOOLS[kind] && kind !== 'mcp') fail(`tools do not apply to a ${kind} account`);
      if (change.methods !== undefined && kind !== 'http') fail('methods only apply to http accounts');
      if (change.paths !== undefined && kind !== 'http' && kind !== 'web') fail('paths only apply to http and web accounts');
      if (change.blockedPaths !== undefined && kind !== 'web') fail('blockedPaths only apply to web accounts');
      let shape: AccessShape;
      try {
        shape = nextAccess(kind, current, change, current?.cache ?? null);
      } catch (error) {
        fail((error as Error).message);
        return null;
      }
      const known = staticToolNames(kind) ?? current?.cache?.map((tool) => tool.name);
      const unknown = known && shape.tools?.filter((tool) => !known.includes(tool));
      if (unknown?.length) fail(`unknown tools on ${accountName}: ${unknown.join(', ')}`);
      const google = googleScopes(kind);
      if (google && shape.level === 'read' && (!shape.tools || shape.tools.some((tool) => !google.readTools.includes(tool)))) {
        fail(`a read access on ${KIND_LABEL[kind]} can only have tools ${google.readTools.join(', ')}`);
      }
      if (kind === 'http' && shape.level === 'read' && shape.methods?.some((method) => !READ_METHODS.includes(method))) fail('a read access can only use GET and HEAD');
      if (kind === 'http') for (const path of shape.paths ?? []) if (!path.startsWith('/')) fail(`path ${path} must start with /`);
      if (kind === 'web' && !shape.paths?.length) fail('a web access needs paths: the sites it opens, e.g. shop.example.com or example.com/store/x');
      if (kind === 'web') for (const entry of shape.paths ?? []) if (!parseWebEntry(entry)) fail(`${entry} is not a site: give host[/path] without scheme, e.g. example.com/store/x; *.example.com adds every subdomain`);
      return shape;
    };

    switch (change.op) {
      case 'account.create':
        if (sim.accounts.has(change.name)) fail(`account ${change.name} already exists`);
        checkKindFields(change.kind, change);
        if (change.kind === 'mcp' && !change.url) fail('an mcp account needs url');
        if (change.kind === 'http' && !change.baseUrl) fail('an http account needs baseUrl');
        sim.accounts.set(change.name, { kind: change.kind });
        break;
      case 'account.update': {
        const found = account(change.account);
        if (!found) break;
        checkKindFields(found.kind, change);
        if (Object.keys(change).length === 2) fail('nothing to change');
        if (change.rename !== undefined) {
          rename(sim.accounts, renamedAccounts, 'account', change.account, change.rename);
          for (const a of sim.accesses.values()) if (a.account === change.account) a.account = change.rename;
        }
        break;
      }
      case 'account.delete':
        if (!account(change.account)) break;
        sim.accounts.delete(change.account);
        for (const [name, a] of sim.accesses) {
          if (a.account === change.account) sim.accesses.delete(name);
        }
        break;
      case 'access.create': {
        const found = account(change.account);
        if (sim.accesses.has(change.name)) fail(`access ${change.name} already exists`);
        if (!found) break;
        if (found.kind === 'secret' && [...sim.accesses.values()].some((a) => a.account === change.account)) fail('a secret account has exactly one access');
        const shape = checkAccess(found.kind, change.account, null, change);
        if (shape) sim.accesses.set(change.name, { ...shape, account: change.account, cache: null });
        break;
      }
      case 'access.update': {
        const found = access(change.access);
        if (!found) break;
        const kind = sim.accounts.get(found.account)?.kind ?? 'mcp';
        if (kind === 'secret') {
          fail('a secret access has nothing to change');
          break;
        }
        if (Object.keys(change).length === 2) fail('nothing to change');
        const shape = checkAccess(kind, found.account, found, change);
        if (shape) sim.accesses.set(change.access, { ...found, ...shape });
        if (change.rename !== undefined) rename(sim.accesses, renamedAccesses, 'access', change.access, change.rename);
        break;
      }
      case 'access.delete':
        if (access(change.access)) sim.accesses.delete(change.access);
        break;
      case 'client.create':
        if (sim.clients.has(change.id)) fail(`client ${change.id} already exists`);
        sim.clients.set(change.id, { revoked: false });
        break;
      case 'client.update':
        if (client(change.client) && Object.keys(change).length === 2) fail('nothing to change');
        break;
      case 'client.revoke': {
        const found = client(change.client);
        if (found) found.revoked = true;
        break;
      }
      case 'grant.add':
      case 'grant.remove': {
        const found = client(change.client);
        const target = access(change.access);
        if (!found || !target) break;
        const key = `${change.client}|${change.access}`;
        if (change.op === 'grant.add' && sim.grants.has(key)) fail(`${change.client} can already use ${change.access}`);
        if (change.op === 'grant.remove' && !sim.grants.has(key)) fail(`${change.client} can't use ${change.access} today`);
        if (change.op === 'grant.add') sim.grants.add(key);
        else sim.grants.delete(key);
        break;
      }
    }
  });
  return errors.length ? { ok: false, errors } : { ok: true, changes };
}

// ---- describe, risks, summary -------------------------------------------------------------------

function lookup(snapshot: ConfigSnapshot) {
  const accountById = new Map(snapshot.accounts.map((a) => [a.id, a]));
  const accountByName = new Map(snapshot.accounts.map((a) => [a.name, a]));
  const sliceByName = new Map(snapshot.slices.map((s) => [s.name, s]));
  return {
    account: (name: string) => accountByName.get(name) ?? null,
    access: (name: string) => sliceByName.get(name) ?? null,
    accountOf: (slice: Slice) => accountById.get(slice.accountId) ?? null,
    client: (id: string) => snapshot.clients.find((c) => c.id === id) ?? null,
    usersOf: (slice: Slice) => snapshot.grants.filter((g) => g.sliceId === slice.id).map((g) => g.clientId),
    accessesOf: (account: Account) => snapshot.slices.filter((s) => s.accountId === account.id),
  };
}

const list = (items: string[] | null, none = 'all') => (items === null ? none : items.length ? items.join(', ') : 'none');

function listDiff(key: string, before: string[] | null, after: string[] | null, none = 'all'): DiffLine[] {
  if (before === null || after === null) {
    if (JSON.stringify(before) === JSON.stringify(after)) return [{ sign: ' ', key, value: list(before, none) }];
    return [
      { sign: '-', key, value: list(before, none) },
      { sign: '+', key, value: list(after, none) },
    ];
  }
  const all = [...before, ...after.filter((item) => !before.includes(item))];
  return all.map((item) => ({ sign: !after.includes(item) ? '-' : !before.includes(item) ? '+' : ' ', key, value: item }));
}

function fieldDiff(key: string, before: string | undefined, after: string | undefined): DiffLine[] {
  if (after === undefined || after === before) return before ? [{ sign: ' ', key, value: before }] : [];
  return [...(before ? [{ sign: '-' as const, key, value: before }] : []), { sign: '+', key, value: after }];
}

export function describeChange(snapshot: ConfigSnapshot, change: Change, proposal: Change[] = []): { title: string; lines: DiffLine[] } {
  const find = lookup(snapshot);
  const title = TITLES[change.op];
  const accessLabel = (name: string) => {
    const slice = find.access(name);
    const account = slice && find.accountOf(slice);
    return slice && account ? `${account.label || account.name} · ${LEVEL_LABEL[slice.level]} (${name})` : name;
  };
  const add = (key: string, value: string | undefined): DiffLine[] => (value ? [{ sign: '+', key, value }] : []);
  switch (change.op) {
    case 'account.create':
      return {
        title,
        lines: [
          ...add('name', change.name),
          ...add('kind', KIND_LABEL[change.kind]),
          ...add('nickname', change.label),
          ...add('server URL', change.url),
          ...add('base URL', change.baseUrl),
          ...add('key header', change.keyHeader),
          ...add('key query parameter', change.keyQuery),
        ],
      };
    case 'account.update': {
      const account = find.account(change.account);
      const config = account?.config ?? {};
      return {
        title,
        lines: [
          { sign: ' ', key: 'account', value: change.account },
          ...(change.rename ? fieldDiff('name', change.account, change.rename) : []),
          ...fieldDiff('nickname', account?.label, change.label),
          ...fieldDiff('server URL', config.url, change.url),
          ...fieldDiff('base URL', config.baseUrl, change.baseUrl),
          ...fieldDiff('key header', config.keyHeader, change.keyHeader),
          ...fieldDiff('key query parameter', config.keyQuery, change.keyQuery),
        ],
      };
    }
    case 'account.delete': {
      const account = find.account(change.account);
      return {
        title,
        lines: [
          { sign: '-', key: 'account', value: account ? `${change.account} (${KIND_LABEL[account.kind]})` : change.account },
          ...(account ? find.accessesOf(account).map((s) => ({ sign: '-' as const, key: 'access', value: `${s.name} · ${LEVEL_LABEL[s.level]}` })) : []),
        ],
      };
    }
    case 'access.create': {
      const kind = find.account(change.account)?.kind ?? proposal.flatMap((c) => (c.op === 'account.create' && c.name === change.account ? [c.kind] : []))[0];
      let shape: AccessShape | null = null;
      try {
        shape = nextAccess(kind, null, change, null);
      } catch {}
      return {
        title,
        lines: [
          { sign: '+', key: 'name', value: change.name },
          { sign: '+', key: 'account', value: change.account },
          { sign: '+', key: 'level', value: LEVEL_LABEL[shape?.level ?? change.level] },
          ...add('vendor permission', shape?.scope || undefined),
          ...(kind === 'http' || kind === 'web' ? [] : add('tools', list(shape?.tools ?? null, kind === 'mcp' && change.level === 'read' ? 'read-only tools (set on connect)' : 'all'))),
          ...(kind === 'web' ? (shape?.paths ?? []).map((entry) => ({ sign: '+' as const, key: 'site', value: entry })) : []),
          ...(kind === 'web' ? (shape?.blockedPaths ?? []).map((path) => ({ sign: '+' as const, key: 'blocked page', value: path })) : []),
          ...(kind === 'http' ? add('methods', list(shape?.methods ?? null, 'GET, HEAD')) : []),
          ...(kind === 'http' ? add('paths', list(shape?.paths ?? null)) : []),
        ],
      };
    }
    case 'access.update': {
      const slice = find.access(change.access);
      const kind = slice ? find.accountOf(slice)?.kind : undefined;
      let next: AccessShape | null = null;
      try {
        next = slice && nextAccess(kind, slice, change, slice.toolsCache);
      } catch {}
      if (!slice || !next) return { title, lines: [{ sign: ' ', key: 'access', value: change.access }] };
      return {
        title,
        lines: [
          { sign: ' ', key: 'access', value: accessLabel(change.access) },
          ...(change.rename ? fieldDiff('name', change.access, change.rename) : []),
          ...fieldDiff('level', LEVEL_LABEL[slice.level], LEVEL_LABEL[next.level]),
          ...(next.scope !== slice.scope ? fieldDiff('vendor permission', slice.scope || undefined, next.scope) : []),
          ...(kind !== 'http' && kind !== 'web' && (change.tools !== undefined || change.level) ? listDiff('tool', slice.tools, next.tools) : []),
          ...(kind === 'web' && change.paths !== undefined ? listDiff('site', slice.paths, next.paths, 'none') : []),
          ...(kind === 'web' && change.blockedPaths !== undefined ? listDiff('blocked page', slice.blockedPaths ?? [], next.blockedPaths ?? [], 'none') : []),
          ...(kind === 'http' && (change.methods !== undefined || change.level) ? listDiff('method', slice.methods ?? READ_METHODS, next.methods ?? READ_METHODS) : []),
          ...(kind === 'http' && change.paths !== undefined ? listDiff('path', slice.paths, next.paths) : []),
        ],
      };
    }
    case 'access.delete': {
      const slice = find.access(change.access);
      return {
        title,
        lines: [
          { sign: '-', key: 'access', value: accessLabel(change.access) },
          ...(slice ? find.usersOf(slice).map((id) => ({ sign: '-' as const, key: 'used by', value: id })) : []),
        ],
      };
    }
    case 'client.create':
      return {
        title,
        lines: [
          { sign: '+', key: 'client', value: change.id },
          ...add('description', change.label),
          { sign: '+', key: 'config tools', value: change.configAccess ?? 'none' },
          { sign: '+', key: 'key', value: 'created on approve, shown only to you' },
        ],
      };
    case 'client.update': {
      const client = find.client(change.client);
      return {
        title,
        lines: [
          { sign: ' ', key: 'client', value: change.client },
          ...fieldDiff('description', client?.label || undefined, change.label),
          ...fieldDiff('config tools', client?.configAccess, change.configAccess),
        ],
      };
    }
    case 'client.revoke':
      return { title, lines: [{ sign: '-', key: 'client', value: `${change.client} (key stops working)` }] };
    case 'grant.add':
    case 'grant.remove':
      return { title, lines: [{ sign: change.op === 'grant.add' ? '+' : '-', key: change.client, value: `can use ${accessLabel(change.access)}` }] };
  }
}

export function risks(snapshot: ConfigSnapshot, changes: Change[]): Risk[] {
  const find = lookup(snapshot);
  const created = new Map<string, { level: AccessLevel; account: string }>();
  const kinds = new Map(snapshot.accounts.map((a) => [a.name, a.kind]));
  const out: Risk[] = [];
  const accessInfo = (name: string) => {
    const slice = find.access(name);
    const account = slice && find.accountOf(slice);
    return created.get(name) ?? (slice && account ? { level: slice.level, account: account.name } : null);
  };
  const writeText = (client: string, accountName: string) => {
    const account = find.account(accountName);
    const kind = kinds.get(accountName);
    return `${client} could ${writeAction(kind)} ${kind === 'gmail' ? 'as' : 'in'} ${account?.label || accountName}.`;
  };
  for (const change of changes) {
    switch (change.op) {
      case 'account.create':
        kinds.set(change.name, change.kind);
        out.push({
          level: 'info',
          text: change.kind === 'web'
            ? `${change.name} is a web site: nothing to connect. Chrome on a client that can use it opens its sites within a minute.`
            : googleScopes(change.kind) || change.kind === 'mcp'
            ? `After approval you still connect ${change.name} yourself (sign-in happens here, not via the agent).`
            : `After approval you paste the ${change.kind === 'http' ? 'API key' : 'secret'} for ${change.name} here yourself.`,
        });
        break;
      case 'account.update':
        if (change.url !== undefined || change.baseUrl !== undefined) out.push({ level: 'warn', text: `Changing the URL of ${change.account} disconnects its accesses; you reconnect them here.` });
        break;
      case 'account.delete': {
        const account = find.account(change.account);
        const count = account ? find.accessesOf(account).length : 0;
        out.push({ level: 'stop', text: `Deletes ${change.account} and its ${count} access${count === 1 ? '' : 'es'}; every client loses them.` });
        break;
      }
      case 'access.create': {
        const kind = kinds.get(change.account);
        const level = kind === 'secret' ? 'secret' : change.level;
        created.set(change.name, { level, account: change.account });
        if (level === 'secret') out.push({ level: 'stop', text: `${change.name} hands out the raw secret of ${change.account}.` });
        if (level === 'write' && kind !== 'web') out.push({ level: 'warn', text: `${change.name} can ${writeAction(kind)} in ${change.account}.` });
        if (kind === 'web') out.push(...webRisks(change.name, change.paths ?? [], change.blockedPaths ?? []));
        break;
      }
      case 'access.update': {
        const info = accessInfo(change.access);
        if (change.rename) out.push({ level: 'warn', text: `Tools and URLs of ${change.access} move to ${change.rename}; chats that loaded the old names need a restart.` });
        if (change.level === 'write' && info?.level !== 'write') out.push({ level: 'warn', text: `${change.access} widens to read & write.` });
        const added = change.tools === null ? ['all tools'] : Array.isArray(change.tools) ? null : (change.tools?.add ?? []);
        if (added?.length) out.push({ level: 'warn', text: `${change.access} gains ${added.join(', ')}.` });
        if (change.methods === null || change.methods?.some((method) => !READ_METHODS.includes(method))) out.push({ level: 'warn', text: `${change.access} may use methods that change data.` });
        const slice = find.access(change.access);
        if (slice && find.accountOf(slice)?.kind === 'web' && (change.paths !== undefined || change.blockedPaths !== undefined)) {
          const next = nextAccess('web', slice, change, null);
          out.push(...webRisks(change.access, (next.paths ?? []).filter((entry) => !slice.paths?.includes(entry)), next.blockedPaths ?? [], next.paths ?? []));
        }
        break;
      }
      case 'access.delete': {
        const slice = find.access(change.access);
        const users = slice ? find.usersOf(slice) : [];
        out.push({ level: 'stop', text: `Deletes ${change.access}${users.length ? `; ${users.join(', ')} lose${users.length === 1 ? 's' : ''} it` : ''}.` });
        break;
      }
      case 'client.create':
        out.push({ level: 'warn', text: `A new client key will be created for ${change.id}. It is shown only to you, never to the agent.` });
        break;
      case 'client.update':
        if (change.configAccess === 'read') out.push({ level: 'info', text: `${change.client} will see the config: names, levels, who can use what. Never keys or tokens.` });
        break;
      case 'client.revoke':
        out.push({ level: 'stop', text: `Revokes ${change.client}: its key stops working and its waiting proposals are rejected.` });
        break;
      case 'grant.add': {
        const info = accessInfo(change.access);
        if (info?.level === 'write') out.push({ level: 'warn', text: writeText(change.client, info.account) });
        if (info?.level === 'secret') out.push({ level: 'stop', text: `${change.client} would get the raw secret ${change.access}.` });
        break;
      }
      case 'grant.remove':
        break;
    }
  }
  return out;
}

const SHOPPING = /(^|\.)(amazon|flipkart|myntra|ajio|meesho|snapdeal|nykaa|tatacliq|jiomart|bigbasket|blinkit|zepto|swiggy|zomato|croma|ebay|aliexpress|walmart|etsy)\./;

function webRisks(name: string, added: string[], blocked: string[], all = added): Risk[] {
  const out: Risk[] = added.filter((entry) => entry.startsWith('*.')).map((entry) => ({ level: 'warn' as const, text: `${name} opens ${entry}: every subdomain of ${entry.slice(2)}, not one host.` }));
  const shop = all.find((entry) => SHOPPING.test(parseWebEntry(entry)?.host ?? ''));
  if (shop && !blocked.length) out.push({ level: 'warn', text: `${name} opens shopping site ${shop} but blocks no pages; add its checkout and payment pages to blockedPaths.` });
  return out;
}

export function summarize(snapshot: ConfigSnapshot, changes: Change[]): string[] {
  return changes.map((change) => {
    const title = TITLES[change.op];
    switch (change.op) {
      case 'account.create':
        return `${title}: ${change.name} (${KIND_LABEL[change.kind]}); the owner connects it in the app after approval`;
      case 'access.create':
        return `${title}: ${change.name} on ${change.account} (${LEVEL_LABEL[change.level]})`;
      case 'client.create':
        return `${title}: ${change.id}; the owner gets the key, not you`;
      case 'grant.add':
        return `${title}: ${change.client} can use ${change.access}`;
      case 'grant.remove':
        return `${title}: ${change.client} can no longer use ${change.access}`;
      default: {
        const lines = describeChange(snapshot, change).lines.filter((line) => line.sign !== ' ');
        const target = 'account' in change ? change.account : 'access' in change ? change.access : change.client;
        return `${title}: ${target}${lines.length ? ` (${lines.map((line) => `${line.sign}${line.key} ${line.value}`).join('; ')})` : ''}`;
      }
    }
  });
}

export function configHash(snapshot: ConfigSnapshot, changes: Change[]): string {
  const find = lookup(snapshot);
  const accounts = new Set<string>();
  const accesses = new Set<string>();
  const clients = new Set<string>();
  for (const change of changes) {
    if ('account' in change) accounts.add(change.account);
    if ('access' in change) accesses.add(change.access);
    if ('client' in change) clients.add(change.client);
    if (change.op === 'account.create') accounts.add(change.name);
    if (change.op === 'access.create') accesses.add(change.name);
    if (change.op === 'client.create') clients.add(change.id);
  }
  for (const name of accounts) {
    const account = find.account(name);
    if (account) for (const s of find.accessesOf(account)) accesses.add(s.name);
  }
  const sliceIds = new Set(snapshot.slices.filter((s) => accesses.has(s.name)).map((s) => s.id));
  const state = {
    accounts: [...accounts].sort().map((name) => {
      const a = find.account(name);
      return [name, a && { kind: a.kind, label: a.label, config: a.config }];
    }),
    accesses: [...accesses].sort().map((name) => {
      const s = find.access(name);
      return [name, s && { account: find.accountOf(s)?.name, level: s.level, scope: s.scope, tools: s.tools, methods: s.methods, paths: s.paths, blockedPaths: s.blockedPaths, cache: s.toolsCache?.map((t) => t.name) ?? null }];
    }),
    clients: [...clients].sort().map((id) => {
      const c = find.client(id);
      return [id, c && { label: c.label, configAccess: c.configAccess, revoked: c.revokedAt !== null }];
    }),
    grants: snapshot.grants
      .filter((g) => clients.has(g.clientId) || sliceIds.has(g.sliceId))
      .map((g) => `${g.clientId}|${g.sliceId}`)
      .sort(),
  };
  return sha256(JSON.stringify(state));
}

// ---- apply --------------------------------------------------------------------------------------

export async function applyChanges(deps: Deps, changes: Change[]): Promise<{ results: ApplyResult[]; newKeys: Array<{ id: string; key: string }> }> {
  return deps.db.transaction(async (db) => {
    const snapshot = await store.loadSnapshot(db);
    const accounts = new Map(snapshot.accounts.map((a) => [a.name, a]));
    const slices = new Map(snapshot.slices.map((s) => [s.name, s]));
    const clients = new Set(snapshot.clients.map((c) => c.id));
    const results: ApplyResult[] = [];
    const newKeys: Array<{ id: string; key: string }> = [];
    const account = (name: string) => accounts.get(name) ?? fail(`account ${name} does not exist`);
    const slice = (name: string) => slices.get(name) ?? fail(`access ${name} does not exist`);
    const existingClient = (id: string) => clients.has(id) || fail(`client ${id} does not exist`);
    const kindOf = (s: Slice) => [...accounts.values()].find((a) => a.id === s.accountId)?.kind;
    const disconnect = (s: Slice) => store.updateSlice(db, s.id, { credentialEnc: null, expiresAt: null, status: 'disconnected', lastError: null });

    for (const change of changes) {
      switch (change.op) {
        case 'account.create': {
          const config = { url: change.url, baseUrl: change.baseUrl, keyHeader: change.keyHeader, keyQuery: change.keyQuery };
          const created = await store.createAccount(db, { name: change.name, kind: change.kind, label: change.label ?? '', config: JSON.parse(JSON.stringify(config)) });
          accounts.set(created.name, created);
          results.push({ op: change.op, name: change.name, ...(change.kind === 'web' ? {} : { needsConnect: true }) });
          break;
        }
        case 'account.update': {
          const found = account(change.account);
          const config = { ...found.config };
          if (change.url !== undefined) config.url = change.url;
          if (change.baseUrl !== undefined) config.baseUrl = change.baseUrl;
          if (change.keyHeader !== undefined) [config.keyHeader, config.keyQuery] = [change.keyHeader, undefined];
          if (change.keyQuery !== undefined) [config.keyQuery, config.keyHeader] = [change.keyQuery, undefined];
          const moved = config.url !== found.config.url || config.baseUrl !== found.config.baseUrl;
          await store.updateAccount(db, found.id, { name: change.rename, label: change.label, config: JSON.parse(JSON.stringify(config)) });
          if (moved) for (const s of slices.values()) if (s.accountId === found.id) await disconnect(s);
          if (change.rename) {
            accounts.delete(change.account);
            accounts.set(change.rename, { ...found, name: change.rename });
          }
          results.push({ op: change.op, name: change.rename ?? change.account, ...(moved ? { needsConnect: true } : {}) });
          break;
        }
        case 'account.delete': {
          const found = account(change.account);
          await store.deleteAccount(db, found.id);
          accounts.delete(change.account);
          for (const [name, s] of slices) if (s.accountId === found.id) slices.delete(name);
          results.push({ op: change.op, name: change.account });
          break;
        }
        case 'access.create': {
          const found = account(change.account);
          if (found.kind === 'secret' && [...slices.values()].some((s) => s.accountId === found.id)) fail('a secret account has exactly one access');
          const shape = nextAccess(found.kind, null, change, null);
          const web = found.kind === 'web';
          const created = await store.createSlice(db, { accountId: found.id, name: change.name, ...shape, ...(web ? { status: 'ok' as const } : {}) });
          slices.set(created.name, created);
          results.push({ op: change.op, name: change.name, ...(web ? {} : { needsConnect: true }) });
          break;
        }
        case 'access.update': {
          const found = slice(change.access);
          const kind = kindOf(found);
          if (kind === 'secret') fail('a secret access has nothing to change');
          const shape = nextAccess(kind, found, change, found.toolsCache);
          await store.updateSlice(db, found.id, { ...shape, name: change.rename });
          const rescoped = !!kind && googleScopes(kind) !== null && shape.scope !== found.scope && found.status !== 'disconnected';
          if (rescoped) await disconnect(found);
          const name = change.rename ?? found.name;
          slices.delete(found.name);
          slices.set(name, { ...found, ...shape, name });
          results.push({ op: change.op, name, ...(rescoped ? { needsConnect: true } : {}) });
          break;
        }
        case 'access.delete': {
          await store.deleteSlice(db, slice(change.access).id);
          slices.delete(change.access);
          results.push({ op: change.op, name: change.access });
          break;
        }
        case 'client.create': {
          const { key, hash } = newClientKey(change.id);
          await store.createClient(db, change.id, change.label ?? '', hash, change.configAccess ?? 'none');
          clients.add(change.id);
          newKeys.push({ id: change.id, key });
          results.push({ op: change.op, name: change.id });
          break;
        }
        case 'client.update':
          existingClient(change.client);
          if (change.label !== undefined) await store.updateClientLabel(db, change.client, change.label);
          if (change.configAccess !== undefined) await store.setClientConfigAccess(db, change.client, change.configAccess);
          results.push({ op: change.op, name: change.client });
          break;
        case 'client.revoke':
          existingClient(change.client);
          await store.revokeClient(db, change.client);
          await store.rejectPendingOfClient(db, change.client, 'client revoked');
          results.push({ op: change.op, name: change.client });
          break;
        case 'grant.add':
        case 'grant.remove':
          existingClient(change.client);
          await store.setGrant(db, change.client, slice(change.access).id, change.op === 'grant.add');
          results.push({ op: change.op, name: `${change.client} → ${change.access}` });
          break;
      }
    }
    return { results, newKeys };
  });
}

function fail(message: string): never {
  throw new Error(message);
}

// ---- list_config output -------------------------------------------------------------------------

const toolsOf = (kind: AccountKind, slice: Slice): Tool[] => STATIC_TOOLS[kind] ?? (kind === 'mcp' ? (slice.toolsCache ?? []) : []);

export function publicConfig(snapshot: ConfigSnapshot, clientId: string, account?: string): object {
  const sliceName = new Map(snapshot.slices.map((s) => [s.id, s.name]));
  return {
    accounts: snapshot.accounts
      .filter((a) => account === undefined || a.name === account)
      .map((a) => ({
        name: a.name,
        kind: a.kind,
        label: a.label,
        ...(a.config.url ? { url: a.config.url } : {}),
        ...(a.config.baseUrl ? { baseUrl: a.config.baseUrl } : {}),
        ...(a.config.keyHeader ? { keyHeader: a.config.keyHeader } : {}),
        ...(a.config.keyQuery ? { keyQuery: a.config.keyQuery } : {}),
        accesses: snapshot.slices
          .filter((s) => s.accountId === a.id)
          .map((s) => ({
            name: s.name,
            level: s.level,
            status: s.status,
            tools: s.tools,
            available: toolsOf(a.kind, s).map((tool) => ({ name: tool.name, readOnly: tool.annotations?.readOnlyHint === true })),
            methods: s.methods,
            paths: s.paths,
            ...(s.blockedPaths ? { blockedPaths: s.blockedPaths } : {}),
            lastUsedAt: s.lastUsedAt,
          })),
      })),
    clients: snapshot.clients.map((c) => ({
      id: c.id,
      label: c.label,
      configAccess: c.configAccess,
      revoked: c.revokedAt !== null,
      lastSeenAt: c.lastSeenAt,
      canUse: snapshot.grants.filter((g) => g.clientId === c.id).map((g) => sliceName.get(g.sliceId) ?? ''),
    })),
    you: clientId,
  };
}
