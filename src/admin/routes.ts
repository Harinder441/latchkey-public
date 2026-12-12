import { Hono } from 'hono';
import { BLOCKED_PATH, parseWebEntry } from '../access.js';
import type { Deps } from '../app.js';
import { cachedTools, errorText, readOnlyToolNames, refreshToolsCache } from '../connectors/index.js';
import { newClientKey, sha256 } from '../crypto.js';
import * as store from '../db.js';
import type { ConfigSnapshot } from '../db.js';
import { clientOAuth } from '../oauth/clients.js';
import { saveCredential } from '../oauth/tokens.js';
import { applyChanges, configHash, describeChange, risks, validateChanges } from '../proposals.js';
import type { AccessLevel, Account, AccountKind, Change, ConfigAccess, Credential, Door, GrantedSlice, Proposal } from '../types.js';
import { approvalBinding, passkeyRoutes, requireAdmin, stepUpOptions, verifyStepUp } from './auth.js';
import {
  AccountPage,
  AccountsPage,
  ActivityPage,
  ApprovalPage,
  ApprovalsPage,
  type ChangeBlock,
  ClientCreatedPage,
  ClientPage,
  ClientsPage,
  ConnectPage,
  HomePage,
  MessagePage,
  NewClientPage,
  WizardPage,
  type WizardState,
  type WizardStep,
} from './pages.js';
import { isToday } from './ui.js';

const KINDS: AccountKind[] = ['mcp', 'gmail', 'gdrive', 'http', 'secret'];
const CONFIG_VALUES: ConfigAccess[] = ['none', 'read', 'propose'];
const DOORS: Door[] = ['mcp', 'proxy', 'secret', 'admin', 'browser'];
const ALL_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

const text = (value: unknown) => (typeof value === 'string' ? value.trim() : '');
const values = (value: unknown) => [value ?? []].flat().map(String);
const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((item) => b.includes(item));
const canonical = (value: unknown): string =>
  JSON.stringify(value, (_key, item) => (item && typeof item === 'object' && !Array.isArray(item) ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => a.localeCompare(b))) : item));
const accountPath = (account: Pick<Account, 'name'>) => `/admin/accounts/${encodeURIComponent(account.name)}`;

function list(value: unknown): string[] | null {
  const items = text(value)
    .split(/[\s,]+/)
    .filter(Boolean);
  return items.length ? items : null;
}

function credentialFrom(form: Record<string, unknown>): Credential | null {
  if (form.type === 'none') return { type: 'none' };
  if (form.type === 'bearer' && text(form.token)) return { type: 'bearer', token: text(form.token) };
  if (form.type === 'apiKey' && text(form.key)) return { type: 'apiKey', key: text(form.key) };
  if (form.type === 'secret' && typeof form.value === 'string' && form.value) return { type: 'secret', value: form.value };
  return null;
}

function wizardState(get: (key: string) => string, all: (key: string) => string[]): WizardState {
  const kind = get('kind') as AccountKind;
  const keyHow = get('keyHow');
  return {
    kind: KINDS.includes(kind) ? kind : null,
    label: get('label'),
    name: get('name'),
    url: get('url'),
    baseUrl: get('baseUrl').replace(/\/$/, ''),
    keyHow: keyHow === 'bearer' || keyHow === 'query' ? keyHow : 'header',
    keyName: get('keyName'),
    levels: all('levels').filter((level): level is 'read' | 'write' => level === 'read' || level === 'write'),
  };
}

function machineName(state: WizardState): string {
  if (state.name) return state.name;
  const slug = state.label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30).replace(/-$/, '');
  if (state.kind !== 'gmail' && state.kind !== 'gdrive') return slug;
  return slug.startsWith(state.kind) ? slug : `${state.kind}-${slug}`.slice(0, 36).replace(/-$/, '');
}

function detailsError(state: WizardState): string | null {
  if (!state.label) return 'Give it a nickname.';
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(machineName(state))) return 'The name agents see must be a–z, 0–9 and dashes.';
  if (state.kind === 'mcp' && !state.url) return 'Give the server URL.';
  if (state.kind === 'http' && !state.baseUrl) return 'Give the base URL.';
  if (state.kind === 'http' && state.keyHow !== 'bearer' && !state.keyName) return 'Give the header or parameter name.';
  return null;
}

const accessName = (accountName: string, level: 'read' | 'write' | null) => `${accountName.replace(/-/g, '_')}${level ? `_${level}` : ''}`;

function wizardChanges(state: WizardState, who: string[]): Change[] {
  const name = machineName(state);
  const kind = state.kind!;
  const account: Change = {
    op: 'account.create',
    name,
    kind,
    label: state.label,
    ...(kind === 'mcp' ? { url: state.url } : {}),
    ...(kind === 'http' ? { baseUrl: state.baseUrl } : {}),
    ...(kind === 'http' && state.keyHow === 'header' ? { keyHeader: state.keyName } : {}),
    ...(kind === 'http' && state.keyHow === 'query' ? { keyQuery: state.keyName } : {}),
  };
  const levels = kind === 'secret' ? [null] : state.levels;
  const accesses: Change[] = levels.map((level) => ({ op: 'access.create', account: name, name: accessName(name, level), level: level ?? 'custom' }));
  const grants: Change[] = who.flatMap((pair) => {
    const [level, client] = pair.split('|') as [string, string];
    const target = kind === 'secret' ? null : level === 'read' || level === 'write' ? level : undefined;
    return target === undefined || !client ? [] : [{ op: 'grant.add', client, access: accessName(name, target) }];
  });
  return [account, ...accesses, ...grants];
}

function describe(snapshot: ConfigSnapshot, change: Change, proposal: Change[]): ChangeBlock {
  try {
    return { change, ...describeChange(snapshot, change, proposal) };
  } catch {
    const lines = Object.entries(change)
      .filter(([key]) => key !== 'op')
      .map(([key, value]) => ({ sign: '+' as const, key, value: typeof value === 'string' ? value : JSON.stringify(value) }));
    return { change, title: change.op, lines };
  }
}

function riskList(snapshot: ConfigSnapshot, changes: Change[]) {
  try {
    return risks(snapshot, changes);
  } catch {
    return [];
  }
}

function connectLinks(snapshot: ConfigSnapshot, proposal: Proposal): Array<{ name: string; href: string }> {
  const names = new Set<string>();
  for (const result of proposal.results ?? []) {
    if (!result.needsConnect) continue;
    const slice = snapshot.slices.find((s) => s.name === result.name);
    const account = snapshot.accounts.find((a) => a.name === result.name || a.id === slice?.accountId);
    if (account) names.add(account.name);
  }
  return [...names].map((name) => ({ name, href: `${accountPath({ name })}?connect=1` }));
}

class Conflict extends Error {}

export function adminRoutes(deps: Deps): Hono {
  const { db, env } = deps;
  const routes = new Hono();
  const audit = (action: string, sliceId: string | null, detail?: string, ok = true) =>
    store.writeAudit(db, { clientId: null, sliceId, door: 'admin', action, ok, ...(detail ? { detail } : {}) });
  const pending = () => store.countPending(db);
  const sliceNamesOf = (slices: GrantedSlice[]) => new Map(slices.map(({ slice }) => [slice.id, slice.name]));

  routes.route('/', passkeyRoutes(deps));
  routes.use('*', requireAdmin(env));

  routes.get('/', async (c) => {
    const [accounts, slices, clients, grants, proposals, rows] = await Promise.all([
      store.listAccounts(db),
      store.listSlices(db),
      store.listClients(db),
      store.listGrants(db),
      store.listProposals(db, { status: 'pending' }),
      store.listAudit(db, { limit: 1000 }),
    ]);
    const calls = rows.filter((row) => row.door !== 'admin');
    const today = calls.filter((row) => isToday(row.at));
    return c.html(
      HomePage({
        accounts,
        slices,
        clients,
        grants,
        pending: proposals,
        recent: rows.slice(0, 7),
        today: { calls: today.length, failed: today.filter((row) => !row.ok).length },
        lastCall: calls[0] ?? null,
        sliceNames: sliceNamesOf(slices),
      }),
    );
  });

  /* ---------- accounts ---------- */

  routes.get('/accounts', async (c) => {
    const [accounts, slices, grants] = await Promise.all([store.listAccounts(db), store.listSlices(db), store.listGrants(db)]);
    return c.html(AccountsPage({ accounts, slices, grants, pending: await pending() }));
  });

  routes.get('/accounts/new', async (c) => {
    const state = wizardState((key) => text(c.req.query(key)), (key) => c.req.queries(key) ?? []);
    let step = (c.req.query('step') ?? 'kind') as WizardStep;
    if (!['kind', 'details', 'access', 'who'].includes(step) || !state.kind) step = 'kind';
    let error: string | undefined;
    if (step === 'access' || step === 'who') {
      const problem = detailsError(state);
      if (problem) [step, error] = ['details', problem];
    }
    if (step === 'access' && !state.levels.length) state.levels = ['read'];
    if (step === 'who' && state.kind !== 'secret' && !state.levels.length) [step, error] = ['access', 'Pick at least one level.'];
    const props = { step, state, machineName: machineName(state), clients: await store.listClients(db), pending: await pending() };
    return c.html(WizardPage(error ? { ...props, error } : props));
  });

  routes.post('/accounts/new', async (c) => {
    const form = await c.req.parseBody({ all: true });
    const state = wizardState((key) => text([form[key]].flat()[0]), (key) => values(form[key]));
    const problem = !state.kind ? 'Pick a kind.' : detailsError(state);
    const changes = problem ? [] : wizardChanges(state, values(form.who));
    const checked = problem ? null : validateChanges(await store.loadSnapshot(db), changes);
    const errors = problem ? [problem] : checked && !checked.ok ? checked.errors : [];
    if (errors.length) {
      const page = WizardPage({ step: 'who', state, machineName: machineName(state), clients: await store.listClients(db), error: errors.join(' · '), pending: await pending() });
      return c.html(page, 400);
    }
    try {
      await applyChanges(deps, changes);
    } catch (error) {
      const page = WizardPage({ step: 'who', state, machineName: machineName(state), clients: await store.listClients(db), error: errorText(error), pending: await pending() });
      return c.html(page, 400);
    }
    await audit('account.create', null, machineName(state));
    return c.redirect(`${accountPath({ name: machineName(state) })}?connect=1`);
  });

  routes.get('/accounts/:name', async (c) => {
    const account = await store.getAccountByName(db, c.req.param('name'));
    if (!account) return c.html(MessagePage({ title: 'No such account', body: `There is no account called ${c.req.param('name')}.`, back: '/admin/accounts', backLabel: 'Accounts' }), 404);
    const [all, clients, grants, rows] = await Promise.all([store.listSlices(db), store.listClients(db), store.listGrants(db), store.listAudit(db, { limit: 300 })]);
    const slices = all.filter((g) => g.account.id === account.id);
    const ids = new Set(slices.map((g) => g.slice.id));
    const saved = c.req.query('saved');
    const props = {
      account,
      slices,
      clients,
      grants,
      recent: rows.filter((row) => row.sliceId && ids.has(row.sliceId)).slice(0, 6),
      sliceNames: sliceNamesOf(all),
      tools: new Map(slices.map((g) => [g.slice.id, cachedTools(g)])),
      connect: c.req.query('connect') === '1',
      googleReady: Boolean(env.googleClientId && env.googleClientSecret),
      pending: await pending(),
    };
    return c.html(AccountPage(saved ? { ...props, flash: `Saved ${saved}.` } : props));
  });

  routes.post('/accounts/:name/delete', async (c) => {
    const account = await store.getAccountByName(db, c.req.param('name'));
    if (account) {
      await store.deleteAccount(db, account.id);
      await audit('account.delete', null, account.name);
    }
    return c.redirect('/admin/accounts');
  });

  routes.post('/accounts/:name/accesses', async (c) => {
    const account = await store.getAccountByName(db, c.req.param('name'));
    if (!account) return c.text('account not found', 404);
    const level = (await c.req.parseBody()).level === 'write' ? 'write' : 'read';
    const name = accessName(account.name, level);
    const changes: Change[] = [{ op: 'access.create', account: account.name, name, level }];
    const checked = validateChanges(await store.loadSnapshot(db), changes);
    const back = accountPath(account);
    if (!checked.ok) return c.html(MessagePage({ title: 'Access not added', body: checked.errors.join(' · '), back }), 400);
    try {
      await applyChanges(deps, checked.changes);
    } catch (error) {
      return c.html(MessagePage({ title: 'Access not added', body: errorText(error), back }), 400);
    }
    await audit('slice.create', null, name);
    return c.redirect(`${back}?connect=1#access-${name}`);
  });

  /* ---------- accesses (code: slices) ---------- */

  const withSlice = async (id: string) => store.getSlice(db, id);
  const backTo = (granted: GrantedSlice, saved?: string) => `${accountPath(granted.account)}${saved ? `?saved=${encodeURIComponent(saved)}` : ''}#access-${granted.slice.name}`;

  routes.get('/slices/:id', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    return granted ? c.redirect(accountPath(granted.account)) : c.redirect('/admin/accounts');
  });

  routes.post('/slices/:id/credential', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted) return c.text('slice not found', 404);
    const credential = credentialFrom(await c.req.parseBody());
    if (!credential) return c.text('missing value', 400);
    await saveCredential(deps, granted.slice.id, credential);
    await audit('slice.connect', granted.slice.id, credential.type);
    if (granted.account.kind === 'mcp') await refreshToolsCache(deps, granted.slice.id).catch(() => undefined);
    return c.redirect(backTo(granted, granted.slice.name));
  });

  routes.post('/slices/:id/refresh', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted) return c.text('slice not found', 404);
    await refreshToolsCache(deps, granted.slice.id).catch(() => undefined);
    return c.redirect(backTo(granted));
  });

  routes.post('/slices/:id/readonly', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted) return c.text('slice not found', 404);
    await store.updateSlice(db, granted.slice.id, { tools: readOnlyToolNames(cachedTools(granted)), level: 'read' });
    await audit('slice.allowlist', granted.slice.id, 'read-only preset');
    return c.redirect(backTo(granted, granted.slice.name));
  });

  routes.post('/slices/:id/tools', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted || granted.account.kind !== 'mcp') return c.text('slice not found', 404);
    const available = cachedTools(granted);
    const names = values((await c.req.parseBody({ all: true })).tool).filter((name) => available.some((tool) => tool.name === name));
    const all = names.length === available.length;
    const level: AccessLevel = all ? 'write' : sameSet(names, readOnlyToolNames(available)) ? 'read' : 'custom';
    await store.updateSlice(db, granted.slice.id, { tools: all ? null : names, level });
    await audit('slice.allowlist', granted.slice.id, `${names.length} of ${available.length} tools`);
    return c.redirect(backTo(granted, granted.slice.name));
  });

  routes.post('/slices/:id/calls', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted || granted.account.kind !== 'http') return c.text('slice not found', 404);
    const form = await c.req.parseBody();
    const methods = list(form.methods)?.map((method) => method.toUpperCase()) ?? null;
    if (methods?.some((method) => !ALL_METHODS.includes(method))) return c.html(MessagePage({ title: 'Not saved', body: `Methods must be among ${ALL_METHODS.join(', ')}.`, back: backTo(granted) }), 400);
    const level: AccessLevel = !methods || sameSet(methods, ['GET', 'HEAD']) ? 'read' : sameSet(methods, ALL_METHODS) ? 'write' : 'custom';
    await store.updateSlice(db, granted.slice.id, { methods, paths: list(form.paths), level });
    await audit('slice.allowlist', granted.slice.id);
    return c.redirect(backTo(granted, granted.slice.name));
  });

  routes.post('/slices/:id/sites', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted || granted.account.kind !== 'web') return c.text('slice not found', 404);
    const form = await c.req.parseBody();
    const paths = list(form.paths)?.map((entry) => entry.toLowerCase()) ?? [];
    const blockedPaths = list(form.blockedPaths) ?? [];
    const bad = [...paths.filter((entry) => !parseWebEntry(entry)), ...blockedPaths.filter((path) => !BLOCKED_PATH.test(path) || /(^|\/)\.\.?(\/|$)/.test(path))];
    if (!paths.length || bad.length)
      return c.html(MessagePage({ title: 'Not saved', body: bad.length ? `Not a site or page: ${bad.join(', ')}` : 'Give at least one site.', back: backTo(granted) }), 400);
    await store.updateSlice(db, granted.slice.id, { paths, blockedPaths: blockedPaths.length ? blockedPaths : null });
    await audit('slice.allowlist', granted.slice.id, `${paths.length} sites, ${blockedPaths.length} blocked`);
    return c.redirect(backTo(granted, granted.slice.name));
  });

  routes.post('/slices/:id/grants', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted) return c.text('slice not found', 404);
    const wanted = new Set(values((await c.req.parseBody({ all: true })).client));
    const clients = (await store.listClients(db)).filter((client) => !client.revokedAt);
    const has = new Set((await store.listGrants(db)).filter((g) => g.sliceId === granted.slice.id).map((g) => g.clientId));
    for (const client of clients) {
      if (wanted.has(client.id) === has.has(client.id)) continue;
      await store.setGrant(db, client.id, granted.slice.id, wanted.has(client.id));
      await audit(wanted.has(client.id) ? 'grant.add' : 'grant.remove', granted.slice.id, client.id);
    }
    return c.redirect(backTo(granted, 'who can use it'));
  });

  routes.post('/slices/:id/delete', async (c) => {
    const granted = await withSlice(c.req.param('id'));
    if (!granted) return c.redirect('/admin/accounts');
    await store.deleteSlice(db, granted.slice.id);
    await audit('slice.delete', null, granted.slice.name);
    return c.redirect(accountPath(granted.account));
  });

  /* ---------- clients ---------- */

  routes.get('/clients', async (c) => {
    const [clients, slices, grants, accounts] = await Promise.all([store.listClients(db), store.listSlices(db), store.listGrants(db), store.listAccounts(db)]);
    const saved = c.req.query('saved');
    const props = { clients, slices, grants, accounts, view: c.req.query('view') === 'matrix' ? ('matrix' as const) : ('clients' as const), pending: await pending() };
    return c.html(ClientsPage(saved ? { ...props, flash: `${saved} saved.` } : props));
  });

  routes.get('/clients/new', async (c) => c.html(NewClientPage({ pending: await pending() })));

  routes.post('/clients', async (c) => {
    const form = await c.req.parseBody();
    const id = text(form.id);
    const configAccess = CONFIG_VALUES.includes(form.configAccess as ConfigAccess) ? (form.configAccess as ConfigAccess) : 'none';
    if (!/^[a-z0-9-]{1,40}$/.test(id)) return c.html(NewClientPage({ error: 'Name must be 1–40 characters of a–z, 0–9 and dashes.', pending: await pending() }), 400);
    const { key, hash } = newClientKey(id);
    try {
      await store.createClient(db, id, text(form.label), hash, configAccess);
    } catch (error) {
      return c.html(NewClientPage({ error: `Client not created: ${errorText(error)}`, pending: await pending() }), 400);
    }
    await audit('client.create', null, id);
    c.header('Cache-Control', 'no-store');
    return c.html(ClientCreatedPage({ id, key, publicUrl: env.publicUrl, pending: await pending() }));
  });

  routes.post('/clients/grants', async (c) => {
    const wanted = new Set(values((await c.req.parseBody({ all: true })).grant));
    const existing = new Set((await store.listGrants(db)).map((g) => `${g.clientId}|${g.sliceId}`));
    const changes = [...[...wanted].filter((g) => !existing.has(g)).map((g) => [g, true] as const), ...[...existing].filter((g) => !wanted.has(g)).map((g) => [g, false] as const)];
    for (const [pair, granted] of changes) {
      const [clientId, sliceId] = pair.split('|') as [string, string];
      await store.setGrant(db, clientId, sliceId, granted);
      await audit(granted ? 'grant.add' : 'grant.remove', sliceId, clientId);
    }
    return c.redirect(`/admin/clients?view=matrix&saved=${changes.length === 1 ? '1 change' : `${changes.length} changes`}`);
  });

  routes.get('/clients/:id', async (c) => {
    const id = c.req.param('id');
    const client = (await store.listClients(db)).find((x) => x.id === id);
    if (!client) return c.html(MessagePage({ title: 'No such client', body: `There is no client called ${id}.`, back: '/admin/clients', backLabel: 'Clients' }), 404);
    const [accesses, recent, slices, signedInApps] = await Promise.all([
      store.listAccessesOfClient(db, id),
      store.listAudit(db, { clientId: id, limit: 8 }),
      store.listSlices(db),
      store.countRefreshTokens(db, id),
    ]);
    const saved = c.req.query('saved');
    const props = { client, accesses, recent, sliceNames: sliceNamesOf(slices), signedInApps, pending: await pending() };
    return c.html(ClientPage(saved ? { ...props, flash: `${saved} saved.` } : props));
  });

  routes.post('/clients/:id/config', async (c) => {
    const id = c.req.param('id');
    const value = (await c.req.parseBody()).configAccess as ConfigAccess;
    if (!CONFIG_VALUES.includes(value)) return c.text('unknown config access', 400);
    await store.setClientConfigAccess(db, id, value);
    await audit('client.config', null, `${id}: ${value}`);
    return c.redirect(`/admin/clients/${id}?saved=Config%20tools`);
  });

  routes.post('/clients/:id/revoke', async (c) => {
    const id = c.req.param('id');
    await store.revokeClient(db, id);
    await store.rejectPendingOfClient(db, id, 'client revoked');
    await audit('client.revoke', null, id);
    return c.redirect(`/admin/clients/${id}`);
  });

  /* ---------- approvals ---------- */

  routes.get('/approvals', async (c) => {
    const tab = c.req.query('tab') === 'decided' ? 'decided' : 'pending';
    const [proposals, snapshot] = await Promise.all([store.listProposals(db, { status: tab }), store.loadSnapshot(db)]);
    const toCheck = new Map(proposals.filter((p) => p.status === 'pending').map((p) => [p.id, riskList(snapshot, p.changes).filter((r) => r.level !== 'info').length]));
    return c.html(ApprovalsPage({ proposals, tab, pending: await pending(), toCheck }));
  });

  const clientsOAuth = clientOAuth(deps);
  const connectBinding = (requestId: string, clientId: string) => sha256(`connect|${requestId}|${clientId}`);

  routes.get('/approvals/connect/:requestId', async (c) => {
    const request = await clientsOAuth.getRequest(c.req.param('requestId')).catch(() => null);
    if (!request) return c.html(MessagePage({ title: 'Sign-in request expired', body: 'Start the connection again from the app.', back: '/admin' }), 404);
    const clients = (await store.listClients(db)).filter((client) => !client.revokedAt);
    const uses = await Promise.all(clients.map(async (client) => ({ id: client.id, label: client.label, accesses: (await store.listAccessesOfClient(db, client.id)).map((g) => g.slice.name) })));
    return c.html(ConnectPage({ requestId: c.req.param('requestId'), appName: request.appName, redirectHost: new URL(request.redirectUri).host, clients: uses, pending: await pending() }));
  });

  routes.post('/approvals/connect/:requestId/options', async (c) => {
    const { clientId } = (await c.req.json().catch(() => ({}))) as { clientId?: unknown };
    if (typeof clientId !== 'string') return c.json({ ok: false, error: 'Pick a client.' }, 400);
    const options = await stepUpOptions(c, deps, connectBinding(c.req.param('requestId'), clientId));
    return options ? c.json(options) : c.json({ ok: false, error: 'No passkey is registered.' }, 409);
  });

  routes.post('/approvals/connect/:requestId/approve', async (c) => {
    const requestId = c.req.param('requestId');
    const { clientId, response } = (await c.req.json().catch(() => ({}))) as { clientId?: unknown; response?: unknown };
    if (typeof clientId !== 'string') return c.json({ ok: false, error: 'Pick a client.' }, 400);
    if (!(await verifyStepUp(c, deps, connectBinding(requestId, clientId), response))) return c.json({ ok: false, error: 'Passkey check failed. Try again.' }, 403);
    try {
      const redirect = await clientsOAuth.approve(requestId, clientId);
      await store.writeAudit(db, { clientId, sliceId: null, door: 'admin', action: 'client.oauth.connect', ok: true, detail: new URL(redirect).host });
      c.header('Cache-Control', 'no-store');
      return c.json({ ok: true, redirect });
    } catch (error) {
      return c.json({ ok: false, error: errorText(error) }, 400);
    }
  });

  routes.post('/approvals/connect/:requestId/deny', async (c) => {
    const redirect = await clientsOAuth.deny(c.req.param('requestId')).catch(() => null);
    return redirect ? c.redirect(redirect) : c.redirect('/admin');
  });

  routes.get('/approvals/:id', async (c) => {
    const proposal = await store.getProposal(db, c.req.param('id'));
    if (!proposal) return c.html(MessagePage({ title: 'No such proposal', body: 'It may have been removed with its client.', back: '/admin/approvals', backLabel: 'Approvals' }), 404);
    const [snapshot, clientToday] = await Promise.all([store.loadSnapshot(db), store.listAccessesOfClient(db, proposal.clientId)]);
    const pendingNow = proposal.status === 'pending';
    return c.html(
      ApprovalPage({
        proposal,
        client: snapshot.clients.find((client) => client.id === proposal.clientId) ?? null,
        blocks: proposal.changes.map((change) => describe(snapshot, change, proposal.changes)),
        original: proposal.originalChanges?.map((change, _i, all) => describe(snapshot, change, all)) ?? null,
        risks: pendingNow ? riskList(snapshot, proposal.changes) : [],
        hash: pendingNow ? configHash(snapshot, proposal.changes) : '',
        edit: pendingNow && c.req.query('edit') === '1',
        reject: pendingNow && c.req.query('reject') === '1',
        clientIds: snapshot.clients.filter((client) => !client.revokedAt).map((client) => client.id),
        clientToday,
        connectLinks: proposal.status === 'applied' ? connectLinks(snapshot, proposal) : [],
        pending: await pending(),
      }),
    );
  });

  routes.post('/approvals/:id/reject', async (c) => {
    const id = c.req.param('id');
    const note = text((await c.req.parseBody()).note).slice(0, 500);
    if (!(await store.decideProposal(db, id, { status: 'rejected', note: note || null }))) {
      return c.html(MessagePage({ title: 'Already decided', body: 'This proposal is no longer waiting.', back: `/admin/approvals/${id}` }), 409);
    }
    await audit('proposal.reject', null, id);
    return c.redirect(`/admin/approvals/${id}`);
  });

  async function checkApproval(id: string, body: { changes?: unknown; hash?: unknown }) {
    const proposal = await store.getProposal(db, id);
    if (!proposal || proposal.status !== 'pending') return { status: 409 as const, error: 'This proposal is no longer waiting.' };
    const snapshot = await store.loadSnapshot(db);
    const checked = validateChanges(snapshot, body.changes);
    if (!checked.ok) return { status: 400 as const, error: checked.errors.join(' · ') };
    if (checked.changes.some((change) => change.op === 'client.revoke' && change.client === proposal.clientId)) {
      return { status: 400 as const, error: `A proposal from ${proposal.clientId} cannot revoke ${proposal.clientId}; revoke it from the client page.` };
    }
    const hash = typeof body.hash === 'string' ? body.hash : '';
    if (configHash(snapshot, checked.changes) !== hash) return { status: 409 as const, error: 'Config changed since you opened this. Reloading with the new diff.' };
    return { proposal, changes: checked.changes, binding: approvalBinding(id, checked.changes, hash) };
  }

  routes.post('/approvals/:id/approve/options', async (c) => {
    const checked = await checkApproval(c.req.param('id'), await c.req.json().catch(() => ({})));
    if ('error' in checked) return c.json({ ok: false, error: checked.error }, checked.status);
    const options = await stepUpOptions(c, deps, checked.binding);
    if (!options) return c.json({ ok: false, error: 'No passkey is registered.' }, 409);
    return c.json(options);
  });

  routes.post('/approvals/:id/approve', async (c) => {
    const id = c.req.param('id');
    const body = (await c.req.json().catch(() => ({}))) as { response?: unknown; changes?: unknown; hash?: unknown };
    const proposal = await store.getProposal(db, id);
    if (!proposal || proposal.status !== 'pending') return c.json({ ok: false, error: 'This proposal is no longer waiting.' }, 409);
    const changesSeen = validateChanges(await store.loadSnapshot(db), body.changes);
    if (!changesSeen.ok) return c.json({ ok: false, error: changesSeen.errors.join(' · ') }, 400);
    const hash = typeof body.hash === 'string' ? body.hash : '';
    const passkeyId = await verifyStepUp(c, deps, approvalBinding(id, changesSeen.changes, hash), body.response);
    if (!passkeyId) return c.json({ ok: false, error: 'Passkey check failed. Try again.' }, 403);
    const checked = await checkApproval(id, { changes: changesSeen.changes, hash });
    if ('error' in checked) return c.json({ ok: false, error: checked.error }, checked.status);
    const { changes } = checked;
    const edited = canonical(changes) !== canonical(proposal.changes);
    try {
      const applied = await db.transaction(async (tx) => {
        const result = await applyChanges({ ...deps, db: tx }, changes);
        const decided = await store.decideProposal(tx, id, { status: 'applied', results: result.results, changes, originalChanges: edited ? proposal.changes : null, decidedBy: passkeyId });
        if (!decided) throw new Conflict('This proposal was decided meanwhile; nothing applied.');
        return result;
      });
      await audit('proposal.apply', null, id);
      c.header('Cache-Control', 'no-store');
      return c.json({ ok: true, newKeys: applied.newKeys, results: applied.results });
    } catch (error) {
      if (error instanceof Conflict) return c.json({ ok: false, error: error.message }, 409);
      const message = errorText(error);
      await store.decideProposal(db, id, { status: 'failed', error: message, decidedBy: passkeyId });
      await audit('proposal.fail', null, `${id}: ${message}`, false);
      return c.json({ ok: false, error: `Applying failed; nothing changed: ${message}` }, 422);
    }
  });

  /* ---------- activity ---------- */

  routes.get('/activity', async (c) => {
    const filter = { q: text(c.req.query('q')), client: text(c.req.query('client')), door: text(c.req.query('door')), ok: text(c.req.query('ok')) };
    const door = DOORS.find((d) => d === filter.door);
    const [rows, slices, clients] = await Promise.all([
      store.listAudit(db, {
        limit: 300,
        ...(filter.q ? { q: filter.q } : {}),
        ...(filter.client ? { clientId: filter.client } : {}),
        ...(door ? { door } : {}),
        ...(filter.ok === 'true' || filter.ok === 'false' ? { ok: filter.ok === 'true' } : {}),
      }),
      store.listSlices(db),
      store.listClients(db),
    ]);
    return c.html(ActivityPage({ rows, sliceNames: sliceNamesOf(slices), clients, filter, pending: await pending() }));
  });

  routes.get('/grants', (c) => c.redirect('/admin/clients?view=matrix'));
  routes.get('/audit', (c) => c.redirect('/admin/activity'));

  return routes;
}
