import { beforeAll, beforeEach, expect, test } from 'vitest';
import { readToken, signToken } from '../src/admin/auth.js';
import { decryptCredential, sha256 } from '../src/crypto.js';
import * as store from '../src/db.js';
import type { Db } from '../src/db.js';
import type { Change, Credential } from '../src/types.js';
import { seedClient, seedSlice, testApp, testDb, testEnv } from './helpers.js';
import { softAuthenticator } from './webauthn.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

const session = () => `lk_session=${signToken(testEnv.sessionSecret, 'session', 'admin', 60_000)}`;

function post(path: string, form: Record<string, string | string[]>, headers: Record<string, string> = {}) {
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(form)) for (const item of [value].flat()) body.append(key, item);
  return testApp(db).app.request(path, { method: 'POST', body, headers: { origin: testEnv.publicUrl, cookie: session(), ...headers } });
}

const get = (path: string, cookie = session()) => testApp(db).app.request(path, { headers: { cookie } });

test('signed tokens expire, reject tampering and the wrong purpose', () => {
  const token = signToken('s', 'session', 'admin', 1000, 0);
  expect(readToken('s', 'session', token, 999)).toBe('admin');
  expect(readToken('s', 'session', token, 1000)).toBeNull();
  expect(readToken('s', 'challenge', token, 0)).toBeNull();
  expect(readToken('other', 'session', token, 0)).toBeNull();
  expect(readToken('s', 'session', token.replace('admin', 'admim'), 0)).toBeNull();
  expect(readToken('s', 'session', undefined)).toBeNull();
});

test('setup page needs the setup token and no passkey yet, or a session', async () => {
  const { app } = testApp(db);
  expect((await app.request('/admin/setup')).status).toBe(403);
  expect((await app.request('/admin/setup?token=wrong')).status).toBe(403);
  const ok = await app.request(`/admin/setup?token=${testEnv.adminSetupToken}`);
  expect(ok.status).toBe(200);
  expect(await ok.text()).toContain('Create passkey');

  const options = await app.request(`/admin/setup/options?token=${testEnv.adminSetupToken}`, { method: 'POST', headers: { origin: testEnv.publicUrl } });
  expect((await options.json()).rp.id).toBe('latchkey.test');
  expect(options.headers.get('set-cookie')).toMatch(/lk_challenge=.*HttpOnly.*Secure.*SameSite=Strict/);

  await store.addPasskey(db, { id: 'pk1', publicKey: 'x', counter: 0, transports: null });
  expect((await app.request(`/admin/setup?token=${testEnv.adminSetupToken}`)).status).toBe(403);
  expect((await get('/admin/setup')).status).toBe(200);
});

test('admin pages need a session', async () => {
  const noSession = await get('/admin', '');
  expect(noSession.status).toBe(302);
  expect(noSession.headers.get('location')).toMatch(/^\/admin\/login/);
  const expired = `lk_session=${signToken(testEnv.sessionSecret, 'session', 'admin', -1)}`;
  expect((await get('/admin/accounts', expired)).status).toBe(302);
  expect((await post('/admin/clients', { id: 'mac' }, { cookie: '' })).status).toBe(401);
  expect((await get('/admin')).status).toBe(200);
  expect((await get('/admin/login', '')).status).toBe(200);
});

test('login points to the setup link instead of starting a passkey prompt while no passkey exists', async () => {
  const empty = await get('/admin/login', '');
  expect(await empty.text()).toContain('No passkey is registered yet');
  expect((await post('/admin/login/options', {}, { cookie: '' })).status).toBe(409);

  await store.addPasskey(db, { id: 'pk1', publicKey: 'x', counter: 0, transports: null });
  expect(await (await get('/admin/login', '')).text()).toContain('Log in with passkey');
  expect((await post('/admin/login/options', {}, { cookie: '' })).status).toBe(200);
});

test('POSTs from another origin are refused, even with a session', async () => {
  expect((await post('/admin/clients', { id: 'mac' }, { origin: 'https://evil.test' })).status).toBe(403);
  expect((await post('/admin/login/options', {}, { origin: 'https://evil.test' })).status).toBe(403);
  expect(await store.listClients(db)).toEqual([]);
});

test('a new client key is shown once and only its hash is stored', async () => {
  const created = await post('/admin/clients', { id: 'mac', label: 'MacBook' });
  const html = await created.text();
  const key = /lk_mac_[A-Za-z0-9_-]{43}/.exec(html)?.[0];
  expect(key).toBeTruthy();
  expect(html).toContain('claude mcp add --transport http latchkey https://latchkey.test/mcp');
  const [client] = await store.listClients(db);
  expect(client?.keyHash).toBe(sha256(key!.slice('lk_mac_'.length)));
  expect(await (await get('/admin/clients')).text()).not.toContain(key!);
});


const SECRETS = ['at-SECRET-gmail', 'bearer-SECRET-notion', 'sk_live_SECRETweather', 'postgres://u:SECRETpw@db.test/x'];

async function seedAll() {
  const macKey = await seedClient(db, 'mac');
  await seedClient(db, 'home-server');
  await store.setClientConfigAccess(db, 'mac', 'propose');
  const cred = (credential: Credential) => ({ credential });
  const gmail = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read', ...cred({ type: 'oauth', accessToken: SECRETS[0]! }) });
  const notion = await seedSlice(db, { name: 'notion', kind: 'mcp', config: { url: 'https://mcp.notion.test/mcp' } }, { name: 'notion_read', ...cred({ type: 'bearer', token: SECRETS[1]! }) });
  const weather = await seedSlice(db, { name: 'weather', kind: 'http', config: { baseUrl: 'https://api.weather.test', keyHeader: 'x-api-key' } }, { name: 'weather_read', methods: ['GET', 'HEAD'], ...cred({ type: 'apiKey', key: SECRETS[2]! }) });
  const secret = await seedSlice(db, { name: 'staging-db', kind: 'secret' }, { name: 'staging_db', ...cred({ type: 'secret', value: SECRETS[3]! }) });
  await store.updateSlice(db, gmail.id, { level: 'read' });
  await store.updateSlice(db, notion.id, {
    level: 'read',
    status: 'error',
    lastError: 'upstream 401 <b>bad</b>',
    toolsCache: [
      { name: 'notion-search', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
      { name: 'notion-delete-pages', inputSchema: { type: 'object' } },
    ],
  });
  await store.updateSlice(db, secret.id, { level: 'secret' });
  await store.setGrant(db, 'mac', gmail.id, true);
  await store.setGrant(db, 'home-server', notion.id, true);
  await store.writeAudit(db, { clientId: 'mac', sliceId: gmail.id, door: 'mcp', action: 'gmail_work_read__search', ok: true, detail: '<script>alert(1)</script>' });
  await store.writeAudit(db, { clientId: 'mac', sliceId: weather.id, door: 'proxy', action: 'GET /v1/forecast', ok: false, detail: 'not granted' });
  const proposal = await store.insertProposal(db, {
    clientId: 'mac',
    agent: 'Claude Code <i>x</i>',
    title: 'Let home-server read weather',
    reason: 'Nightly job needs the forecast.',
    changes: [
      { op: 'grant.add', client: 'home-server', access: 'weather_read' },
      { op: 'client.create', id: 'ci-runner', label: 'CI' },
      { op: 'grant.add', client: 'home-server', access: 'staging_db' },
    ],
  });
  return { macKey, gmail, notion, weather, secret, proposal };
}

function postJson(path: string, body: unknown, cookie = '') {
  return testApp(db).app.request(path, {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { origin: testEnv.publicUrl, 'content-type': 'application/json', cookie: [session(), cookie].filter(Boolean).join('; ') },
  });
}

const hashOf = async (id: string) => /data-hash="([0-9a-f]{64})"/.exec(await (await get(`/admin/approvals/${id}`)).text())![1]!;

async function approve(id: string, changes: Change[], hash: string, auth: ReturnType<typeof softAuthenticator>, flags: { uv?: boolean } = {}) {
  const options = await postJson(`/admin/approvals/${id}/approve/options`, { changes, hash });
  expect(options.status).toBe(200);
  const json = await options.json();
  expect(json.userVerification).toBe('required');
  const cookie = options.headers.get('set-cookie')!.split(';')[0]!;
  return postJson(`/admin/approvals/${id}/approve`, { response: auth.assert(json.challenge, flags), changes, hash }, cookie);
}

async function withPasskey() {
  const auth = softAuthenticator('latchkey.test', testEnv.publicUrl);
  await store.addPasskey(db, auth.passkey);
  return auth;
}

test('every page renders with seed data, escapes agent text and never shows a credential or key', async () => {
  const { macKey, proposal } = await seedAll();
  const paths = [
    '/admin',
    '/admin/accounts',
    '/admin/accounts/new',
    '/admin/accounts/new?step=details&kind=mcp',
    '/admin/accounts/new?step=access&kind=gmail&label=Side',
    '/admin/accounts/new?step=who&kind=gmail&label=Side&levels=read&levels=write',
    '/admin/accounts/gmail-work',
    '/admin/accounts/notion?connect=1',
    '/admin/accounts/weather',
    '/admin/accounts/staging-db',
    '/admin/clients',
    '/admin/clients?view=matrix',
    '/admin/clients/new',
    '/admin/clients/mac',
    '/admin/approvals',
    '/admin/approvals?tab=decided',
    `/admin/approvals/${proposal.id}`,
    `/admin/approvals/${proposal.id}?edit=1`,
    `/admin/approvals/${proposal.id}?reject=1`,
    '/admin/activity',
    '/admin/activity?q=forecast&client=mac&door=proxy&ok=false',
  ];
  const secrets = [...SECRETS, macKey, macKey.slice('lk_mac_'.length), (await store.listClients(db))[0]!.keyHash];
  for (const path of paths) {
    const res = await get(path);
    expect(res.status, path).toBe(200);
    const page = await res.text();
    for (const secret of secrets) expect(page, path).not.toContain(secret);
    expect(page, path).not.toContain('<script>alert(1)');
    expect(page, path).not.toContain('<i>x</i>');
  }
  expect(await (await get('/admin')).text()).toContain('2 things need you');
  expect(await (await get('/admin/activity?q=forecast')).text()).not.toContain('gmail_work_read__search');
  expect((await get('/admin/grants')).headers.get('location')).toBe('/admin/clients?view=matrix');
  expect((await get('/admin/audit')).headers.get('location')).toBe('/admin/activity');
  expect((await get('/admin/accounts/nope')).status).toBe(404);
});

test('old slice links redirect to the account page', async () => {
  const slice = await seedSlice(db, { name: 'notion', kind: 'mcp' });
  expect((await get(`/admin/slices/${slice.id}`)).headers.get('location')).toBe('/admin/accounts/notion');
});

test('the wizard creates the account, disconnected accesses with their level and the grants in one go', async () => {
  await seedClient(db, 'mac');
  const res = await post('/admin/accounts/new', { kind: 'gmail', label: 'Side Project', levels: ['read', 'write'], who: ['read|mac'] });
  expect(res.status).toBe(302);
  expect(res.headers.get('location')).toBe('/admin/accounts/gmail-side-project?connect=1');
  const slices = (await store.listSlices(db)).map(({ slice, account }) => ({ account: account.name, label: account.label, name: slice.name, level: slice.level, status: slice.status, scope: slice.scope }));
  expect(slices).toEqual([
    { account: 'gmail-side-project', label: 'Side Project', name: 'gmail_side_project_read', level: 'read', status: 'disconnected', scope: 'https://www.googleapis.com/auth/gmail.readonly' },
    { account: 'gmail-side-project', label: 'Side Project', name: 'gmail_side_project_write', level: 'write', status: 'disconnected', scope: 'https://www.googleapis.com/auth/gmail.modify' },
  ]);
  const read = (await store.listSlices(db))[0]!.slice;
  expect(await store.listGrants(db)).toEqual([{ clientId: 'mac', sliceId: read.id }]);

  await post('/admin/accounts/new', { kind: 'http', label: 'Weather', baseUrl: 'https://api.weather.test/', keyHow: 'header', keyName: 'x-api-key', levels: 'read' });
  const weather = await store.getAccountByName(db, 'weather');
  expect(weather?.config).toEqual({ baseUrl: 'https://api.weather.test', keyHeader: 'x-api-key' });
  expect((await store.listSlices(db)).find((g) => g.account.name === 'weather')?.slice).toMatchObject({ name: 'weather_read', level: 'read', methods: ['GET', 'HEAD'] });

  const refused = await post('/admin/accounts/new', { kind: 'mcp', label: 'Linear', url: 'http://mcp.linear.test', levels: 'read' });
  expect(refused.status).toBe(400);
  expect(await store.getAccountByName(db, 'linear')).toBeNull();
});

test('account actions: credential saved encrypted and never shown, tools and calls set the level, who can use it', async () => {
  const { weather, notion } = await seedAll();
  await post(`/admin/slices/${weather.id}/credential`, { type: 'apiKey', key: 'sk_live_new_123' });
  const saved = (await store.getSlice(db, weather.id))!.slice;
  expect(decryptCredential(saved.credentialEnc!, testEnv.masterKey)).toEqual({ type: 'apiKey', key: 'sk_live_new_123' });
  expect(await (await get('/admin/accounts/weather')).text()).not.toContain('sk_live_new_123');
  expect((await store.listAudit(db)).every((row) => !row.detail?.includes('sk_live_new_123'))).toBe(true);

  await post(`/admin/slices/${weather.id}/calls`, { methods: 'get, post', paths: '/v1/forecast\n/v1/current*' });
  expect((await store.getSlice(db, weather.id))!.slice).toMatchObject({ methods: ['GET', 'POST'], paths: ['/v1/forecast', '/v1/current*'], level: 'custom' });

  await post(`/admin/slices/${notion.id}/tools`, { tool: ['notion-search', 'notion-delete-pages'] });
  expect((await store.getSlice(db, notion.id))!.slice).toMatchObject({ tools: null, level: 'write' });
  await post(`/admin/slices/${notion.id}/readonly`, {});
  expect((await store.getSlice(db, notion.id))!.slice).toMatchObject({ tools: ['notion-search'], level: 'read' });

  await post(`/admin/slices/${notion.id}/grants`, { client: ['mac'] });
  expect((await store.listGrants(db)).filter((g) => g.sliceId === notion.id)).toEqual([{ clientId: 'mac', sliceId: notion.id }]);
});

test('grants matrix adds and removes grants and audits each change', async () => {
  await seedClient(db, 'mac');
  const a = await seedSlice(db, { name: 'notion', kind: 'mcp' });
  const b = await seedSlice(db, { name: 'linear', kind: 'mcp' });

  await post('/admin/clients/grants', { grant: [`mac|${a.id}`] });
  expect(await store.listGrants(db)).toEqual([{ clientId: 'mac', sliceId: a.id }]);
  await post('/admin/clients/grants', { grant: [`mac|${b.id}`] });
  expect(await store.listGrants(db)).toEqual([{ clientId: 'mac', sliceId: b.id }]);

  const actions = (await store.listAudit(db)).map((row) => row.action).sort();
  expect(actions).toEqual(['grant.add', 'grant.add', 'grant.remove']);
});

test('client config access is set from the client page; revoke rejects its waiting proposals', async () => {
  const { proposal } = await seedAll();
  await post('/admin/clients/mac/config', { configAccess: 'read' });
  expect((await store.listClients(db)).find((c) => c.id === 'mac')?.configAccess).toBe('read');
  await post('/admin/clients/mac/revoke', {});
  expect(await store.getProposal(db, proposal.id)).toMatchObject({ status: 'rejected', note: 'client revoked' });
});

test('approve needs a fresh passkey assertion with user verification, bound to the exact changes', async () => {
  const { proposal } = await seedAll();
  const auth = await withPasskey();
  const hash = await hashOf(proposal.id);
  const { changes } = proposal;

  const noCookie = await postJson(`/admin/approvals/${proposal.id}/approve`, { response: auth.assert('x'), changes, hash });
  expect(noCookie.status).toBe(403);

  const options = await postJson(`/admin/approvals/${proposal.id}/approve/options`, { changes, hash });
  const { challenge } = await options.json();
  const cookie = options.headers.get('set-cookie')!.split(';')[0]!;
  const fewer = changes.slice(0, 1);
  const swapped = await postJson(`/admin/approvals/${proposal.id}/approve`, { response: auth.assert(challenge), changes: fewer, hash: await hashOfChanges(fewer) }, cookie);
  expect(swapped.status).toBe(403);

  expect((await approve(proposal.id, changes, hash, auth, { uv: false })).status).toBe(403);
  expect((await store.getProposal(db, proposal.id))?.status).toBe('pending');
  expect(await store.listGrants(db)).toHaveLength(2);
});

const hashOfChanges = async (changes: Change[]) => (await import('../src/proposals.js')).configHash(await store.loadSnapshot(db), changes);

test('approve with a passkey applies every change, shows the new client key once and records who decided', async () => {
  const { proposal } = await seedAll();
  const auth = await withPasskey();
  const res = await approve(proposal.id, proposal.changes, await hashOf(proposal.id), auth);
  expect(res.status).toBe(200);
  expect(res.headers.get('cache-control')).toBe('no-store');
  const body = await res.json();
  expect(body.ok).toBe(true);
  const key = body.newKeys[0].key as string;
  expect(key).toMatch(/^lk_ci-runner_/);

  const decided = (await store.getProposal(db, proposal.id))!;
  expect(decided).toMatchObject({ status: 'applied', decidedBy: auth.passkey.id, originalChanges: null });
  expect(JSON.stringify(decided)).not.toContain(key);
  expect(await store.listGrants(db)).toHaveLength(4);
  for (const path of [`/admin/approvals/${proposal.id}`, '/admin/clients', '/admin/clients/ci-runner', '/admin/activity']) expect(await (await get(path)).text()).not.toContain(key);
  expect((await store.listAudit(db)).map((row) => row.action)).toContain('proposal.apply');

  expect((await postJson(`/admin/approvals/${proposal.id}/approve/options`, { changes: proposal.changes, hash: 'x' })).status).toBe(409);
});

test('a stale hash is refused with 409 and nothing is applied', async () => {
  const { proposal, weather } = await seedAll();
  const auth = await withPasskey();
  const hash = await hashOf(proposal.id);
  const options = await postJson(`/admin/approvals/${proposal.id}/approve/options`, { changes: proposal.changes, hash });
  const { challenge } = await options.json();
  const cookie = options.headers.get('set-cookie')!.split(';')[0]!;
  await store.updateSlice(db, weather.id, { paths: ['/v1/other'] });

  const res = await postJson(`/admin/approvals/${proposal.id}/approve`, { response: auth.assert(challenge), changes: proposal.changes, hash }, cookie);
  expect(res.status).toBe(409);
  expect((await res.json()).error).toMatch(/Config changed/);
  expect((await store.getProposal(db, proposal.id))?.status).toBe('pending');
  expect(await store.listGrants(db)).toHaveLength(2);
  expect((await store.listClients(db)).map((c) => c.id)).not.toContain('ci-runner');

  expect((await postJson(`/admin/approvals/${proposal.id}/approve/options`, { changes: proposal.changes, hash })).status).toBe(409);
});

test('dropping steps applies only the kept ones and keeps what the agent asked for', async () => {
  const { proposal, weather } = await seedAll();
  const auth = await withPasskey();
  const kept = [proposal.changes[0]!];
  const res = await approve(proposal.id, kept, await hashOfChanges(kept), auth);
  expect(res.status).toBe(200);
  expect((await res.json()).newKeys).toEqual([]);
  const decided = (await store.getProposal(db, proposal.id))!;
  expect(decided).toMatchObject({ status: 'applied', changes: kept, originalChanges: proposal.changes });
  expect((await store.listGrants(db)).filter((g) => g.clientId === 'home-server').map((g) => g.sliceId)).toContain(weather.id);
  expect((await store.listClients(db)).map((c) => c.id)).not.toContain('ci-runner');
  expect(await (await get(`/admin/approvals/${proposal.id}`)).text()).toContain('What the agent asked for');
});

test('a change that fails on apply marks the proposal failed and changes nothing', async () => {
  const { proposal } = await seedAll();
  const auth = await withPasskey();
  const hash = await hashOf(proposal.id);
  const options = await postJson(`/admin/approvals/${proposal.id}/approve/options`, { changes: proposal.changes, hash });
  const { challenge } = await options.json();
  const failing: Db = { query: db.query, transaction: async () => Promise.reject(new Error('disk full')) };
  const res = await testApp(failing).app.request(`/admin/approvals/${proposal.id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ response: auth.assert(challenge), changes: proposal.changes, hash }),
    headers: { origin: testEnv.publicUrl, 'content-type': 'application/json', cookie: `${session()}; ${options.headers.get('set-cookie')!.split(';')[0]}` },
  });
  expect(res.status).toBe(422);
  expect(await store.getProposal(db, proposal.id)).toMatchObject({ status: 'failed', error: 'disk full' });
  expect(await store.listGrants(db)).toHaveLength(2);
  expect((await store.listAudit(db)).find((row) => row.action === 'proposal.fail')?.ok).toBe(false);
});

test('reject stores the note for the agent and needs only the session', async () => {
  const { proposal } = await seedAll();
  const res = await post(`/admin/approvals/${proposal.id}/reject`, { note: 'use the read access' });
  expect(res.status).toBe(302);
  expect(await store.getProposal(db, proposal.id)).toMatchObject({ status: 'rejected', note: 'use the read access' });
  expect(await store.listGrants(db)).toHaveLength(2);
  expect((await post(`/admin/approvals/${proposal.id}/reject`, {})).status).toBe(409);
  expect(await (await get(`/admin/approvals/${proposal.id}`)).text()).toContain('use the read access');
});

test('Google Drive accounts: wizard names them gdrive-*, access pages show the Drive permission and Connect with Google', async () => {
  await seedClient(db, 'mac');
  const access = await (await get('/admin/accounts/new?step=access&kind=gdrive&label=Personal')).text();
  expect(access).toContain('<code>gdrive-personal</code>');
  expect(access).toContain('Google permission: drive.readonly + documents + spreadsheets');

  const res = await post('/admin/accounts/new', { kind: 'gdrive', label: 'Personal', levels: ['read', 'write'], who: ['read|mac'] });
  expect(res.headers.get('location')).toBe('/admin/accounts/gdrive-personal?connect=1');
  const slices = (await store.listSlices(db)).map(({ slice }) => [slice.name, slice.scope, slice.tools]);
  expect(slices).toEqual([
    ['gdrive_personal_read', 'https://www.googleapis.com/auth/drive.readonly', ['search', 'list_folder', 'read', 'list_sheets', 'read_sheet']],
    ['gdrive_personal_write', 'https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/documents https://www.googleapis.com/auth/spreadsheets', null],
  ]);

  const page = await (await get('/admin/accounts/gdrive-personal')).text();
  expect(page).toContain('drive.readonly <span class="muted">— Google itself refuses writes</span>');
  expect(page).toContain('drive.readonly + documents + spreadsheets');
  expect(page).toContain('action="/oauth/google/start"');
  expect(page).toContain('Connect with Google');
  expect(page).toContain('create_doc');
});

test('web sites: the access page shows and edits sites and blocked pages, with no connect step; the wizard does not offer them', async () => {
  const slice = await seedSlice(db, { name: 'amazon-in', kind: 'web', label: 'amazon.in' }, { name: 'amazon_in_shop', paths: ['amazon.in'], blockedPaths: ['/gp/buy'] });
  await store.updateSlice(db, slice.id, { status: 'ok' });
  const page = await (await get('/admin/accounts/amazon-in')).text();
  expect(page).toContain('<dt>Sites</dt>');
  expect(page).toContain('<span class="chip">amazon.in</span>');
  expect(page).toContain('<span class="chip">/gp/buy</span>');
  expect(page).toContain(`action="/admin/slices/${slice.id}/sites"`);
  expect(page).not.toContain('Reconnect');
  expect(page).not.toContain('Add access');

  const saved = await post(`/admin/slices/${slice.id}/sites`, { paths: 'Amazon.in\nwww.amazon.in', blockedPaths: '/gp/buy\n/checkout' });
  expect(saved.status).toBe(302);
  expect((await store.getSlice(db, slice.id))!.slice).toMatchObject({ paths: ['amazon.in', 'www.amazon.in'], blockedPaths: ['/gp/buy', '/checkout'] });
  expect((await post(`/admin/slices/${slice.id}/sites`, { paths: 'https://amazon.in', blockedPaths: '' })).status).toBe(400);
  expect((await post(`/admin/slices/${slice.id}/sites`, { paths: 'amazon.in', blockedPaths: 'gp/buy' })).status).toBe(400);
  expect((await store.getSlice(db, slice.id))!.slice.paths).toEqual(['amazon.in', 'www.amazon.in']);
  expect((await store.listAudit(db)).map((a) => [a.door, a.action, a.detail])).toEqual([['admin', 'slice.allowlist', '2 sites, 2 blocked']]);

  expect(await (await get('/admin/accounts/new')).text()).not.toContain('value="web"');
});
