import postgres from 'postgres';
import type { AccessLevel, Account, ApplyResult, AuditEntry, Change, Client, ClientAccess, ConfigAccess, Door, GrantedSlice, Proposal, ProposalStatus, Slice, SliceStatus, Tool } from './types.js';

export interface Db {
  query<T = Row>(text: string, params?: unknown[]): Promise<T[]>;
  transaction<T>(fn: (tx: Db) => Promise<T>): Promise<T>;
}

type Row = Record<string, unknown>;

// jsonb params are passed as JSON text and cast with $n::text::jsonb; a bare $n would make postgres.js store a JSON string.
// Supabase's transaction pooler hangs on pipelined queries (Promise.all), so each Db runs one query at a time.
function oneAtATime(run: (text: string, params: unknown[]) => Promise<unknown>): Db['query'] {
  let last: Promise<unknown> = Promise.resolve();
  return (text, params = []) => {
    const next = last.then(() => run(text, params));
    last = next.catch(() => undefined);
    return next as never;
  };
}

export function postgresDb(url: string): Db {
  const sql = postgres(url, { prepare: false, max: 3, idle_timeout: 20 });
  return {
    query: oneAtATime((text, params) => sql.unsafe(text, params as never[])),
    transaction: async (fn) =>
      (await sql.begin(async (tx) => {
        const txDb: Db = { query: oneAtATime((text, params) => tx.unsafe(text, params as never[])), transaction: (inner) => inner(txDb) };
        return fn(txDb);
      })) as never,
  };
}

const date = (value: unknown) => (value == null ? null : new Date(value as string));

function toAccount(row: Row): Account {
  return { id: row.id as string, name: row.name as string, kind: row.kind as Account['kind'], label: row.label as string, config: (row.config ?? {}) as Account['config'] };
}

function toSlice(row: Row): Slice {
  return {
    id: row.id as string,
    accountId: row.account_id as string,
    name: row.name as string,
    level: (row.level as AccessLevel | undefined) ?? 'custom',
    scope: row.scope as string,
    tools: (row.tools as string[] | null) ?? null,
    methods: (row.methods as string[] | null) ?? null,
    paths: (row.paths as string[] | null) ?? null,
    blockedPaths: (row.blocked_paths as string[] | null) ?? null,
    credentialEnc: (row.credential_enc as string | null) ?? null,
    toolsCache: (row.tools_cache as Tool[] | null) ?? null,
    status: row.status as SliceStatus,
    lastError: (row.last_error as string | null) ?? null,
    expiresAt: date(row.expires_at),
    lastUsedAt: date(row.last_used_at),
  };
}

function toClient(row: Row): Client {
  return {
    id: row.id as string,
    label: row.label as string,
    keyHash: (row.key_hash as string | undefined) ?? '',
    configAccess: (row.config_access as ConfigAccess | undefined) ?? 'none',
    revokedAt: date(row.revoked_at),
    lastSeenAt: date(row.last_seen_at),
  };
}

export async function loadClientAccess(db: Db, clientId: string): Promise<ClientAccess | null> {
  const [row] = await db.query(
    `select c.*, coalesce(json_agg(json_build_object('slice', to_jsonb(s), 'account', to_jsonb(a))) filter (where s.id is not null), '[]') as granted
     from clients c
     left join grants g on g.client_id = c.id
     left join slices s on s.id = g.slice_id
     left join accounts a on a.id = s.account_id
     where c.id = $1
     group by c.id`,
    [clientId],
  );
  if (!row) return null;
  const granted = (row.granted as Array<{ slice: Row; account: Row }>).map(({ slice, account }) => ({ slice: toSlice(slice), account: toAccount(account) }));
  return { client: toClient(row), granted };
}

export async function touchClient(db: Db, clientId: string): Promise<void> {
  await db.query(`update clients set last_seen_at = now() where id = $1`, [clientId]);
}

export async function listAccounts(db: Db): Promise<Account[]> {
  return (await db.query(`select * from accounts order by name`)).map(toAccount);
}

export async function createAccount(db: Db, input: Pick<Account, 'name' | 'kind' | 'label' | 'config'>): Promise<Account> {
  const [row] = await db.query(`insert into accounts (name, kind, label, config) values ($1, $2, $3, $4::text::jsonb) returning *`, [input.name, input.kind, input.label, JSON.stringify(input.config)]);
  return toAccount(row!);
}

export async function getAccountByName(db: Db, name: string): Promise<Account | null> {
  const [row] = await db.query(`select * from accounts where name = $1`, [name]);
  return row ? toAccount(row) : null;
}

export async function updateAccount(db: Db, id: string, patch: Partial<Pick<Account, 'name' | 'label' | 'config'>>): Promise<void> {
  await db.query(`update accounts set name = coalesce($4, name), label = coalesce($2, label), config = coalesce($3::text::jsonb, config) where id = $1`, [
    id,
    patch.label ?? null,
    patch.config ? JSON.stringify(patch.config) : null,
    patch.name ?? null,
  ]);
}

export async function deleteAccount(db: Db, id: string): Promise<void> {
  await db.query(`delete from accounts where id = $1`, [id]);
}

export async function listSlices(db: Db): Promise<GrantedSlice[]> {
  const rows = await db.query(`select to_jsonb(s) as slice, to_jsonb(a) as account from slices s join accounts a on a.id = s.account_id order by s.name`);
  return rows.map((row) => ({ slice: toSlice(row.slice as Row), account: toAccount(row.account as Row) }));
}

export async function getSlice(db: Db, id: string): Promise<GrantedSlice | null> {
  const [row] = await db.query(`select to_jsonb(s) as slice, to_jsonb(a) as account from slices s join accounts a on a.id = s.account_id where s.id = $1`, [id]);
  return row ? { slice: toSlice(row.slice as Row), account: toAccount(row.account as Row) } : null;
}

export async function createSlice(
  db: Db,
  input: Pick<Slice, 'accountId' | 'name' | 'scope' | 'tools' | 'methods' | 'paths'> & Partial<Pick<Slice, 'blockedPaths' | 'status'>> & { level?: AccessLevel },
): Promise<Slice> {
  const [row] = await db.query(
    `insert into slices (account_id, name, level, scope, tools, methods, paths, blocked_paths, status) values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning *`,
    [input.accountId, input.name, input.level ?? 'custom', input.scope, input.tools, input.methods, input.paths, input.blockedPaths ?? null, input.status ?? 'disconnected'],
  );
  return toSlice(row!);
}

export type SlicePatch = Partial<Pick<Slice, 'name' | 'level' | 'scope' | 'tools' | 'methods' | 'paths' | 'blockedPaths' | 'credentialEnc' | 'toolsCache' | 'status' | 'lastError' | 'expiresAt'>>;

const SLICE_COLUMNS: Record<keyof SlicePatch, string> = {
  name: 'name',
  level: 'level',
  scope: 'scope',
  tools: 'tools',
  methods: 'methods',
  paths: 'paths',
  blockedPaths: 'blocked_paths',
  credentialEnc: 'credential_enc',
  toolsCache: 'tools_cache',
  status: 'status',
  lastError: 'last_error',
  expiresAt: 'expires_at',
};

export async function updateSlice(db: Db, id: string, patch: SlicePatch): Promise<void> {
  const keys = (Object.keys(patch) as Array<keyof SlicePatch>).filter((key) => patch[key] !== undefined);
  if (!keys.length) return;
  const sets = keys.map((key, i) => `${SLICE_COLUMNS[key]} = $${i + 2}${key === 'toolsCache' ? '::text::jsonb' : ''}`).join(', ');
  const values = keys.map((key) => (key === 'toolsCache' && patch.toolsCache ? JSON.stringify(patch.toolsCache) : patch[key]));
  await db.query(`update slices set ${sets} where id = $1`, [id, ...values]);
}

export async function markSliceUsed(db: Db, id: string): Promise<void> {
  await db.query(`update slices set last_used_at = now() where id = $1`, [id]);
}

export async function deleteSlice(db: Db, id: string): Promise<void> {
  await db.query(`delete from slices where id = $1`, [id]);
}

export async function listClients(db: Db): Promise<Client[]> {
  return (await db.query(`select * from clients order by id`)).map(toClient);
}

export async function createClient(db: Db, id: string, label: string, keyHash: string, configAccess: ConfigAccess = 'none'): Promise<void> {
  await db.query(`insert into clients (id, label, key_hash, config_access) values ($1, $2, $3, $4)`, [id, label, keyHash, configAccess]);
}

export async function setClientConfigAccess(db: Db, id: string, value: ConfigAccess): Promise<void> {
  await db.query(`update clients set config_access = $2 where id = $1`, [id, value]);
}

export async function updateClientLabel(db: Db, id: string, label: string): Promise<void> {
  await db.query(`update clients set label = $2 where id = $1`, [id, label]);
}

export async function revokeClient(db: Db, id: string): Promise<void> {
  await db.query(`update clients set revoked_at = now() where id = $1`, [id]);
}

export async function listGrants(db: Db): Promise<Array<{ clientId: string; sliceId: string }>> {
  return (await db.query(`select client_id, slice_id from grants`)).map((row) => ({ clientId: row.client_id as string, sliceId: row.slice_id as string }));
}

export async function listAccessesOfClient(db: Db, clientId: string): Promise<GrantedSlice[]> {
  const rows = await db.query(
    `select to_jsonb(s) as slice, to_jsonb(a) as account from grants g join slices s on s.id = g.slice_id join accounts a on a.id = s.account_id where g.client_id = $1 order by s.name`,
    [clientId],
  );
  return rows.map((row) => ({ slice: toSlice(row.slice as Row), account: toAccount(row.account as Row) }));
}

export interface ConfigSnapshot {
  accounts: Account[];
  slices: Slice[];
  clients: Client[];
  grants: Array<{ clientId: string; sliceId: string }>;
}

// Never selects credential_enc or key_hash: in a snapshot credentialEnc is always null and keyHash ''.
export async function loadSnapshot(db: Db): Promise<ConfigSnapshot> {
  const [accounts, slices, clients, grants] = await Promise.all([
    listAccounts(db),
    db.query(`select id, account_id, name, level, scope, tools, methods, paths, blocked_paths, tools_cache, status, last_error, expires_at, last_used_at from slices order by name`),
    db.query(`select id, label, config_access, revoked_at, last_seen_at from clients order by id`),
    listGrants(db),
  ]);
  return { accounts, slices: slices.map(toSlice), clients: clients.map(toClient), grants };
}

export async function setGrant(db: Db, clientId: string, sliceId: string, granted: boolean): Promise<void> {
  if (granted) await db.query(`insert into grants (client_id, slice_id) values ($1, $2) on conflict do nothing`, [clientId, sliceId]);
  else await db.query(`delete from grants where client_id = $1 and slice_id = $2`, [clientId, sliceId]);
}

export async function writeAudit(db: Db, entry: AuditEntry): Promise<void> {
  await db.query(`insert into audit (client_id, slice_id, door, action, ok, detail) values ($1, $2, $3, $4, $5, $6)`, [
    entry.clientId,
    entry.sliceId,
    entry.door,
    entry.action,
    entry.ok,
    entry.detail ?? null,
  ]);
}

export async function listAudit(
  db: Db,
  filter: { limit?: number; clientId?: string; door?: Door; ok?: boolean; q?: string } = {},
): Promise<Array<AuditEntry & { at: Date }>> {
  const where: string[] = [];
  const params: unknown[] = [filter.limit ?? 200];
  const add = (sql: string, value: unknown) => where.push(sql.replace('?', `$${params.push(value)}`));
  if (filter.clientId) add(`client_id = ?`, filter.clientId);
  if (filter.door) add(`door = ?`, filter.door);
  if (filter.ok !== undefined) add(`ok = ?`, filter.ok);
  if (filter.q) add(`strpos(lower(action || ' ' || coalesce(detail, '') || ' ' || coalesce(client_id, '')), lower(?)) > 0`, filter.q);
  const rows = await db.query(`select * from audit ${where.length ? `where ${where.join(' and ')}` : ''} order by at desc, id desc limit $1`, params);
  return rows.map((row) => ({
    at: date(row.at)!,
    clientId: (row.client_id as string | null) ?? null,
    sliceId: (row.slice_id as string | null) ?? null,
    door: row.door as AuditEntry['door'],
    action: row.action as string,
    ok: row.ok as boolean,
    ...(row.detail ? { detail: row.detail as string } : {}),
  }));
}

export interface Passkey {
  id: string;
  publicKey: string;
  counter: number;
  transports: string[] | null;
}

export async function listPasskeys(db: Db): Promise<Passkey[]> {
  const rows = await db.query(`select * from passkeys order by created_at`);
  return rows.map((row) => ({ id: row.id as string, publicKey: row.public_key as string, counter: Number(row.counter), transports: (row.transports as string[] | null) ?? null }));
}

export async function addPasskey(db: Db, passkey: Passkey): Promise<void> {
  await db.query(`insert into passkeys (id, public_key, counter, transports) values ($1, $2, $3, $4)`, [passkey.id, passkey.publicKey, passkey.counter, passkey.transports]);
}

export async function updatePasskeyCounter(db: Db, id: string, counter: number): Promise<void> {
  await db.query(`update passkeys set counter = $2 where id = $1`, [id, counter]);
}

export async function saveOAuthState(db: Db, state: string, sliceId: string, verifier: string, extra: Record<string, unknown> = {}): Promise<void> {
  await db.query(`insert into oauth_states (state, slice_id, verifier, extra) values ($1, $2, $3, $4::text::jsonb)`, [state, sliceId, verifier, JSON.stringify(extra)]);
}

export async function takeOAuthState(db: Db, state: string): Promise<{ sliceId: string; verifier: string; extra: Record<string, unknown> } | null> {
  const [row] = await db.query(`delete from oauth_states where state = $1 and created_at > now() - interval '15 minutes' returning *`, [state]);
  return row ? { sliceId: row.slice_id as string, verifier: row.verifier as string, extra: (row.extra ?? {}) as Record<string, unknown> } : null;
}

export async function sliceExists(db: Db, name: string): Promise<boolean> {
  return (await db.query(`select 1 from slices where name = $1`, [name])).length > 0;
}

export async function deleteClient(db: Db, id: string): Promise<void> {
  await db.query(`delete from clients where id = $1`, [id]);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PROPOSAL_TTL = `interval '7 days'`;

function toProposal(row: Row): Proposal {
  return {
    id: row.id as string,
    clientId: row.client_id as string,
    agent: row.agent as string,
    title: row.title as string,
    reason: row.reason as string,
    changes: row.changes as Change[],
    originalChanges: (row.original_changes as Change[] | null) ?? null,
    status: row.status as ProposalStatus,
    note: (row.note as string | null) ?? null,
    error: (row.error as string | null) ?? null,
    results: (row.results as ApplyResult[] | null) ?? null,
    decidedAt: date(row.decided_at),
    decidedBy: (row.decided_by as string | null) ?? null,
    createdAt: date(row.created_at)!,
  };
}

async function expireOldProposals(db: Db): Promise<void> {
  await db.query(`update proposals set status = 'expired', decided_at = now() where status = 'pending' and created_at < now() - ${PROPOSAL_TTL}`);
}

export async function insertProposal(db: Db, input: Pick<Proposal, 'clientId' | 'agent' | 'title' | 'reason' | 'changes'>): Promise<Proposal> {
  const [row] = await db.query(`insert into proposals (client_id, agent, title, reason, changes) values ($1, $2, $3, $4, $5::text::jsonb) returning *`, [
    input.clientId,
    input.agent,
    input.title,
    input.reason,
    JSON.stringify(input.changes),
  ]);
  return toProposal(row!);
}

export async function getProposal(db: Db, id: string): Promise<Proposal | null> {
  if (!UUID.test(id)) return null;
  const [row] = await db.query(`select * from proposals where id = $1`, [id]);
  return row ? toProposal(row) : null;
}

export async function listProposals(db: Db, filter: { status?: 'pending' | 'decided'; clientId?: string; limit?: number } = {}): Promise<Proposal[]> {
  await expireOldProposals(db);
  const where: string[] = [];
  const params: unknown[] = [filter.limit ?? 100];
  if (filter.status === 'pending') where.push(`status = 'pending'`);
  if (filter.status === 'decided') where.push(`status <> 'pending'`);
  if (filter.clientId) where.push(`client_id = $${params.push(filter.clientId)}`);
  const order = filter.status === 'decided' ? 'coalesce(decided_at, created_at) desc' : 'created_at desc';
  const rows = await db.query(`select * from proposals ${where.length ? `where ${where.join(' and ')}` : ''} order by ${order}, id limit $1`, params);
  return rows.map(toProposal);
}

export async function countPending(db: Db, clientId?: string): Promise<number> {
  await expireOldProposals(db);
  const [row] = await db.query(`select count(*)::int as n from proposals where status = 'pending' and ($1::text is null or client_id = $1)`, [clientId ?? null]);
  return Number(row?.n ?? 0);
}

export interface ProposalDecision {
  status: Exclude<ProposalStatus, 'pending'>;
  note?: string | null;
  error?: string | null;
  results?: ApplyResult[] | null;
  changes?: Change[];
  originalChanges?: Change[] | null;
  decidedBy?: string | null;
}

export async function decideProposal(db: Db, id: string, patch: ProposalDecision): Promise<boolean> {
  if (!UUID.test(id)) return false;
  const json = (value: unknown) => (value == null ? null : JSON.stringify(value));
  const rows = await db.query(
    `update proposals set status = $2, note = $3, error = $4, results = $5::text::jsonb,
       changes = coalesce($6::text::jsonb, changes), original_changes = coalesce($7::text::jsonb, original_changes),
       decided_by = $8, decided_at = now()
     where id = $1 and status = 'pending' returning id`,
    [id, patch.status, patch.note ?? null, patch.error ?? null, json(patch.results), json(patch.changes), json(patch.originalChanges), patch.decidedBy ?? null],
  );
  return rows.length > 0;
}

export async function rejectPendingOfClient(db: Db, clientId: string, note: string): Promise<void> {
  await db.query(`update proposals set status = 'rejected', note = $2, decided_at = now() where client_id = $1 and status = 'pending'`, [clientId, note]);
}

export type OAuthKind = 'app' | 'request' | 'code' | 'refresh';

export async function oauthPut(db: Db, kind: OAuthKind, key: string, data: object, ttlSeconds: number): Promise<void> {
  await db.query(
    `insert into client_oauth (kind, key, data, expires_at) values ($1, $2, $3::text::jsonb, now() + make_interval(secs => $4))
     on conflict (kind, key) do update set data = excluded.data, expires_at = excluded.expires_at`,
    [kind, key, JSON.stringify(data), ttlSeconds],
  );
}

export async function oauthGet<T>(db: Db, kind: OAuthKind, key: string): Promise<T | null> {
  const [row] = await db.query(`select data from client_oauth where kind = $1 and key = $2 and expires_at > now()`, [kind, key]);
  return (row?.data as T) ?? null;
}

export async function oauthTake<T>(db: Db, kind: OAuthKind, key: string): Promise<T | null> {
  const [row] = await db.query(`delete from client_oauth where kind = $1 and key = $2 and expires_at > now() returning data`, [kind, key]);
  return (row?.data as T) ?? null;
}

export async function oauthExtend(db: Db, kind: OAuthKind, key: string, ttlSeconds: number): Promise<void> {
  await db.query(`update client_oauth set expires_at = now() + make_interval(secs => $3) where kind = $1 and key = $2`, [kind, key, ttlSeconds]);
}

export async function oauthCountSince(db: Db, kind: OAuthKind, since: Date): Promise<number> {
  const [row] = await db.query(`select count(*)::int as n from client_oauth where kind = $1 and created_at >= $2`, [kind, since]);
  return Number(row?.n ?? 0);
}

export async function countRefreshTokens(db: Db, clientId: string): Promise<number> {
  const [row] = await db.query(`select count(*)::int as n from client_oauth where kind = 'refresh' and data->>'clientId' = $1 and expires_at > now()`, [clientId]);
  return Number(row?.n ?? 0);
}
