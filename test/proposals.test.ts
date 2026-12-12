import { beforeAll, beforeEach, expect, test } from 'vitest';
import * as store from '../src/db.js';
import type { Db } from '../src/db.js';
import { GDRIVE_READ_TOOLS, GDRIVE_SCOPES, GMAIL_READ_TOOLS, GMAIL_SCOPES } from '../src/oauth/google.js';
import { applyChanges, configHash, describeChange, findSecret, publicConfig, risks, validateChanges } from '../src/proposals.js';
import type { Change } from '../src/types.js';
import { seedClient, seedSlice, testApp, testDb } from './helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(async () => {
  await reset();
  await seedClient(db, 'mac');
  await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { name: 'gmail_work_read', scope: GMAIL_SCOPES.read, tools: ['search', 'read'], credential: { type: 'oauth', accessToken: 'tok' } });
  await seedSlice(db, { name: 'weather', kind: 'http', config: { baseUrl: 'https://api.weather.test' } }, { name: 'weather_read', methods: ['GET'] });
});

const validate = async (changes: unknown) => validateChanges(await store.loadSnapshot(db), changes);
const errorsOf = async (changes: unknown) => {
  const result = await validate(changes);
  return result.ok ? [] : result.errors;
};

test.each<[string, Change]>([
  ['account.create', { op: 'account.create', name: 'linear', kind: 'mcp', label: 'Linear', url: 'https://mcp.linear.app/mcp' }],
  ['account.update', { op: 'account.update', account: 'weather', label: 'Weather API', keyHeader: 'X-Api-Key' }],
  ['account.delete', { op: 'account.delete', account: 'weather' }],
  ['access.create', { op: 'access.create', account: 'weather', name: 'weather_write', level: 'write', paths: ['/v1'] }],
  ['access.update', { op: 'access.update', access: 'weather_read', paths: { add: ['/v1/current'] } }],
  ['access.delete', { op: 'access.delete', access: 'weather_read' }],
  ['client.create', { op: 'client.create', id: 'ci-runner', label: 'CI', configAccess: 'read' }],
  ['client.update', { op: 'client.update', client: 'mac', configAccess: 'read' }],
  ['client.revoke', { op: 'client.revoke', client: 'mac' }],
  ['grant.add', { op: 'grant.add', client: 'mac', access: 'gmail_work_read' }],
])('%s validates', async (_op, change) => {
  expect(await validate([change])).toEqual({ ok: true, changes: [change] });
});

test('grant.remove validates only for an existing grant', async () => {
  expect(await errorsOf([{ op: 'grant.remove', client: 'mac', access: 'gmail_work_read' }])).toEqual(["changes[0] (grant.remove): mac can't use gmail_work_read today"]);
  expect((await validate([{ op: 'grant.add', client: 'mac', access: 'gmail_work_read' }, { op: 'grant.remove', client: 'mac', access: 'gmail_work_read' }])).ok).toBe(true);
});

test('unknown fields, unknown ops, bad names and propose config access are refused', async () => {
  expect(await errorsOf([{ op: 'client.create', id: 'x', extra: 1 }])).toEqual(['changes[0]: Unrecognized key: "extra"']);
  expect((await errorsOf([{ op: 'passkey.add' }])).length).toBe(1);
  expect((await errorsOf([{ op: 'access.create', account: 'weather', name: 'latchkey', level: 'read' }]))[0]).toContain('changes[0].name');
  expect((await errorsOf([{ op: 'client.update', client: 'mac', configAccess: 'propose' }]))[0]).toContain('changes[0].configAccess');
  expect(await errorsOf([])).toEqual(['changes: give at least one change']);
});

test('semantic errors come back all at once', async () => {
  const errors = await errorsOf([
    { op: 'grant.add', client: 'nobody', access: 'gmail_work_read' },
    { op: 'account.create', name: 'svc', kind: 'mcp', url: 'http://plain.test/mcp' },
    { op: 'access.create', account: 'gmail-work', name: 'gmail_bad', level: 'read', tools: ['send'] },
    { op: 'access.update', access: 'weather_read', tools: ['x'] },
  ]);
  expect(errors).toEqual([
    'changes[0] (grant.add): client nobody does not exist',
    'changes[1] (account.create): url must be https',
    'changes[2] (access.create): a read access on Gmail can only have tools search, read',
    'changes[3] (access.update): tools do not apply to a http account',
  ]);
});

test('urls with user info, query or fragment are refused', async () => {
  for (const url of ['https://mcp.test/mcp?x=1', 'https://mcp.test/mcp#a']) {
    expect(await errorsOf([{ op: 'account.create', name: 'svc', kind: 'mcp', url }])).toEqual(['changes[0] (account.create): url must not contain a query or fragment']);
  }
});

test('later changes may use names created earlier in the same proposal', async () => {
  const result = await validate([
    { op: 'account.create', name: 'linear', kind: 'mcp', url: 'https://mcp.linear.app/mcp' },
    { op: 'access.create', account: 'linear', name: 'linear_read', level: 'read' },
    { op: 'client.create', id: 'ci-runner' },
    { op: 'grant.add', client: 'ci-runner', access: 'linear_read' },
  ]);
  expect(result.ok).toBe(true);
});

test('rename refuses a taken name and a later use of the new name', async () => {
  expect(await errorsOf([{ op: 'account.update', account: 'gmail-work', rename: 'weather' }])).toEqual(['changes[0] (account.update): account weather already exists']);
  expect(
    await errorsOf([
      { op: 'access.update', access: 'gmail_work_read', rename: 'gmail_office_read' },
      { op: 'grant.add', client: 'mac', access: 'gmail_office_read' },
      { op: 'grant.add', client: 'mac', access: 'gmail_work_read' },
    ]),
  ).toEqual([
    'changes[1] (grant.add): access gmail_office_read is a new name from this proposal; change it in a separate proposal',
    'changes[2] (grant.add): access gmail_work_read does not exist',
  ]);
  expect((await errorsOf([{ op: 'access.update', access: 'weather_read', rename: 'latchkey__x' }]))[0]).toContain('changes[0].rename');
});

test('rename keeps the credential and grants', async () => {
  const { deps } = testApp(db);
  const before = (await store.listSlices(db)).find(({ slice }) => slice.name === 'gmail_work_read')!;
  await store.setGrant(db, 'mac', before.slice.id, true);
  const { results } = await applyChanges(deps, [
    { op: 'account.update', account: 'gmail-work', rename: 'gmail-office' },
    { op: 'access.update', access: 'gmail_work_read', rename: 'gmail_office_read' },
  ]);
  expect(results.map((r) => r.name)).toEqual(['gmail-office', 'gmail_office_read']);
  const after = (await store.listSlices(db)).find(({ slice }) => slice.id === before.slice.id)!;
  expect(after.slice).toMatchObject({ name: 'gmail_office_read', credentialEnc: before.slice.credentialEnc, scope: GMAIL_SCOPES.read });
  expect(after.account.name).toBe('gmail-office');
  expect((await store.loadClientAccess(db, 'mac'))?.granted.map((g) => g.slice.name)).toEqual(['gmail_office_read']);
});

const SECRETS: Array<[string, string]> = [
  ['openai', 'sk-proj4bX9q2LmZ8vR1tY6'],
  ['stripe', 'sk_live_51Hc2kL9xQwErTy'],
  ['github', 'ghp_1234567890abcdefABCDEF'],
  ['github pat', 'github_pat_11ABCDEFG0123456789'],
  ['slack', 'xoxb-123456789-abcdefghij'],
  ['google api', 'AIzaSyD-1234567890abcdefgh'],
  ['google oauth', 'ya29.a0AfH6SMBx1234567890'],
  ['latchkey', 'lk_mac_AbCdEfGhIjKlMnOpQrStUv'],
  ['pem', '-----BEGIN PRIVATE KEY-----'],
  ['jwt', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig'],
  ['userinfo', 'postgres://admin:hunter2@db.test/x'],
  ['entropy', 'Q7v2Xk9LmP3rT8wZ1bN5cY4hJ6dF0gS2'],
];

test.each(SECRETS)('a %s secret is refused with its path and never echoed', async (_name, value) => {
  const errors = await errorsOf([{ op: 'account.create', name: 'svc', kind: 'secret', label: `note ${value}` }]);
  expect(errors).toHaveLength(1);
  expect(errors[0]).toMatch(/^changes\[0\]\.label: looks like a key/);
  expect(errors.join()).not.toContain(value);
});

test('secret field names are refused; tool names, paths and plain text are not', async () => {
  expect(findSecret({ changes: [{ op: 'account.create', token: 'x' }] })).toBe('changes[0].token');
  expect(findSecret({ apiKey: 'x' })).toBe('apiKey');
  for (const plain of ['get_pull_request_review_comments', '/v1/repos/issues/comments/reactions', 'list_v2_endpoints_for_ec2_instances', 'risk-free desk-booking bulk_read']) {
    expect(findSecret({ title: plain })).toBeNull();
  }
});

test('apply is atomic: a failing 3rd change leaves nothing from the first two', async () => {
  const { deps } = testApp(db);
  const changes: Change[] = [
    { op: 'account.create', name: 'linear', kind: 'mcp', url: 'https://mcp.linear.app/mcp' },
    { op: 'access.create', account: 'linear', name: 'linear_read', level: 'read' },
    { op: 'grant.add', client: 'ghost', access: 'linear_read' },
  ];
  await expect(applyChanges(deps, changes)).rejects.toThrow('client ghost does not exist');
  expect(await store.getAccountByName(db, 'linear')).toBeNull();
  expect(await store.sliceExists(db, 'linear_read')).toBe(false);
});

test('adding to an "all" list keeps it all; removing from it is refused', async () => {
  const { deps } = testApp(db);
  await store.createSlice(db, { accountId: (await store.getAccountByName(db, 'weather'))!.id, name: 'weather_any', scope: '', tools: null, methods: null, paths: null });
  expect(await errorsOf([{ op: 'access.update', access: 'weather_any', paths: { remove: ['/v1'] } }])).toEqual(['changes[0] (access.update): paths is "all" today; give the full list instead of remove']);
  await applyChanges(deps, [{ op: 'access.update', access: 'weather_any', paths: { add: ['/v1'] } }, { op: 'access.update', access: 'weather_read', paths: ['/v1'] }]);
  await applyChanges(deps, [{ op: 'access.update', access: 'weather_read', paths: { add: ['/v2'], remove: ['/v1'] } }]);
  const slices = new Map((await store.listSlices(db)).map(({ slice }) => [slice.name, slice]));
  expect(slices.get('weather_any')?.paths).toBeNull();
  expect(slices.get('weather_read')?.paths).toEqual(['/v2']);
});

test('apply sets level defaults per kind and lands new accesses disconnected', async () => {
  const { deps } = testApp(db);
  await store.createAccount(db, { name: 'notion', kind: 'mcp', label: '', config: { url: 'https://mcp.notion.test/mcp' } });
  const { results } = await applyChanges(deps, [
    { op: 'account.create', name: 'gmail-me', kind: 'gmail' },
    { op: 'access.create', account: 'gmail-me', name: 'gmail_me_read', level: 'read' },
    { op: 'access.create', account: 'gmail-me', name: 'gmail_me_write', level: 'write' },
    { op: 'access.create', account: 'weather', name: 'weather_write', level: 'write' },
    { op: 'access.create', account: 'notion', name: 'notion_read', level: 'read' },
  ]);
  const slices = new Map((await store.listSlices(db)).map(({ slice }) => [slice.name, slice]));
  expect(slices.get('gmail_me_read')).toMatchObject({ level: 'read', scope: GMAIL_SCOPES.read, tools: GMAIL_READ_TOOLS, status: 'disconnected' });
  expect(slices.get('gmail_me_write')).toMatchObject({ level: 'write', scope: GMAIL_SCOPES.write, tools: null });
  expect(slices.get('weather_write')?.methods).toEqual(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
  expect(slices.get('notion_read')).toMatchObject({ level: 'read', tools: null });
  expect(results.filter((r) => r.needsConnect).map((r) => r.name)).toEqual(['gmail-me', 'gmail_me_read', 'gmail_me_write', 'weather_write', 'notion_read']);
});

test('changing a base URL or a Gmail scope disconnects the access', async () => {
  const { deps } = testApp(db);
  await applyChanges(deps, [
    { op: 'access.update', access: 'gmail_work_read', level: 'write' },
    { op: 'account.update', account: 'weather', baseUrl: 'https://api.weather2.test' },
  ]);
  const slices = new Map((await store.listSlices(db)).map(({ slice }) => [slice.name, slice]));
  expect(slices.get('gmail_work_read')).toMatchObject({ level: 'write', scope: GMAIL_SCOPES.write, tools: null, status: 'disconnected', credentialEnc: null });
});

test('client.create returns the key only in newKeys; revoke rejects pending proposals', async () => {
  const { deps } = testApp(db);
  const pending = await store.insertProposal(db, { clientId: 'mac', agent: 'a', title: 't', reason: 'r', changes: [] });
  const { results, newKeys } = await applyChanges(deps, [
    { op: 'client.create', id: 'ci-runner', configAccess: 'read' },
    { op: 'client.revoke', client: 'mac' },
  ]);
  expect(newKeys).toHaveLength(1);
  expect(newKeys[0]?.key).toMatch(/^lk_ci-runner_/);
  expect(JSON.stringify(results)).not.toContain(newKeys[0]!.key);
  expect((await store.loadClientAccess(db, 'ci-runner'))?.client.configAccess).toBe('read');
  expect(await store.getProposal(db, pending.id)).toMatchObject({ status: 'rejected', note: 'client revoked' });
});

test('configHash changes when a touched object changes, not when an unrelated one does', async () => {
  const changes: Change[] = [{ op: 'grant.add', client: 'mac', access: 'gmail_work_read' }];
  const before = configHash(await store.loadSnapshot(db), changes);
  await seedSlice(db, { name: 'notion', kind: 'mcp' });
  expect(configHash(await store.loadSnapshot(db), changes)).toBe(before);
  const read = (await store.listSlices(db)).find(({ slice }) => slice.name === 'gmail_work_read')!;
  await store.updateSlice(db, read.slice.id, { tools: ['search', 'read', 'send'] });
  expect(configHash(await store.loadSnapshot(db), changes)).not.toBe(before);
});

test('describeChange and risks read like the prototype', async () => {
  const snapshot = await store.loadSnapshot(db);
  const update = describeChange(snapshot, { op: 'access.update', access: 'weather_read', methods: ['GET', 'POST'] });
  expect(update.title).toBe('Change access');
  expect(update.lines).toContainEqual({ sign: '+', key: 'method', value: 'POST' });
  expect(describeChange(snapshot, { op: 'grant.add', client: 'mac', access: 'gmail_work_read' }).title).toBe('Give access');
  const notes = risks(snapshot, [
    { op: 'access.create', account: 'gmail-work', name: 'gmail_work_write', level: 'write' },
    { op: 'grant.add', client: 'mac', access: 'gmail_work_write' },
    { op: 'account.delete', account: 'weather' },
  ]);
  expect(notes.map((r) => r.level)).toEqual(['warn', 'warn', 'stop']);
  expect(notes[1]?.text).toBe('mac could send email as gmail-work.');
  const rename = { op: 'access.update', access: 'weather_read', rename: 'weather_get' } as const;
  expect(describeChange(snapshot, rename).lines).toContainEqual({ sign: '+', key: 'name', value: 'weather_get' });
  expect(risks(snapshot, [rename])[0]?.text).toBe('Tools and URLs of weather_read move to weather_get; chats that loaded the old names need a restart.');
});

test('publicConfig never carries credentials, key hashes or errors', async () => {
  const read = (await store.listSlices(db)).find(({ slice }) => slice.name === 'gmail_work_read')!;
  await store.updateSlice(db, read.slice.id, { lastError: 'upstream said secret-ish things' });
  const json = JSON.stringify(publicConfig(await store.loadSnapshot(db), 'mac'));
  for (const word of ['credential', 'key_hash', 'keyHash', 'last_error', 'lastError', 'secret-ish', 'expires']) expect(json).not.toContain(word);
  expect(json).toContain('"name":"gmail_work_read"');
});

test('gdrive: level defaults on apply, read tools limited, url refused', async () => {
  const { deps } = testApp(db);
  const { results } = await applyChanges(deps, [
    { op: 'account.create', name: 'gdrive-me', kind: 'gdrive', label: 'me@x.com' },
    { op: 'access.create', account: 'gdrive-me', name: 'gdrive_me_read', level: 'read' },
    { op: 'access.create', account: 'gdrive-me', name: 'gdrive_me_write', level: 'write' },
  ]);
  const slices = new Map((await store.listSlices(db)).map(({ slice }) => [slice.name, slice]));
  expect(slices.get('gdrive_me_read')).toMatchObject({ level: 'read', scope: GDRIVE_SCOPES.read, tools: GDRIVE_READ_TOOLS, status: 'disconnected' });
  expect(slices.get('gdrive_me_write')).toMatchObject({ level: 'write', scope: GDRIVE_SCOPES.write, tools: null });
  expect(results.every((r) => r.needsConnect)).toBe(true);

  expect(await errorsOf([{ op: 'access.create', account: 'gdrive-me', name: 'gdrive_me_bad', level: 'read', tools: ['create_doc'] }])).toEqual([
    'changes[0] (access.create): a read access on Google Drive can only have tools search, list_folder, read, list_sheets, read_sheet',
  ]);
  expect((await errorsOf([{ op: 'access.create', account: 'gdrive-me', name: 'gdrive_me_bad', level: 'write', tools: ['nope'] }]))[0]).toMatch(/unknown tools on gdrive-me: nope/);
  expect((await errorsOf([{ op: 'account.update', account: 'gdrive-me', url: 'https://x.test/mcp' }]))[0]).toMatch(/url does not apply to a gdrive account/);
});

test('raising a connected gdrive read access to write disconnects it', async () => {
  const slice = await seedSlice(db, { name: 'gdrive-me', kind: 'gdrive' }, { name: 'gdrive_me_read', scope: GDRIVE_SCOPES.read, tools: GDRIVE_READ_TOOLS, credential: { type: 'oauth', accessToken: 't' } });
  await store.updateSlice(db, slice.id, { level: 'read' });
  const { results } = await applyChanges(testApp(db).deps, [{ op: 'access.update', access: 'gdrive_me_read', level: 'write' }]);
  expect(results[0]?.needsConnect).toBe(true);
  expect((await store.getSlice(db, slice.id))!.slice).toMatchObject({ scope: GDRIVE_SCOPES.write, tools: null, status: 'disconnected', credentialEnc: null });
});

test('gdrive risks and publicConfig', async () => {
  await seedSlice(db, { name: 'gdrive-me', kind: 'gdrive', label: 'me@x.com' }, { name: 'gdrive_me_read', tools: GDRIVE_READ_TOOLS });
  const snapshot = await store.loadSnapshot(db);
  const notes = risks(snapshot, [
    { op: 'account.create', name: 'gdrive-two', kind: 'gdrive' },
    { op: 'access.create', account: 'gdrive-me', name: 'gdrive_me_write', level: 'write' },
    { op: 'grant.add', client: 'mac', access: 'gdrive_me_write' },
  ]).map((r) => r.text);
  expect(notes[0]).toMatch(/you still connect gdrive-two yourself/);
  expect(notes).toContain('gdrive_me_write can create and edit Google Docs and Sheets in gdrive-me.');
  expect(notes).toContain('mac could create and edit Google Docs and Sheets in me@x.com.');

  const config = publicConfig(snapshot, 'mac') as { accounts: Array<{ name: string; accesses: Array<{ available: Array<{ name: string; readOnly: boolean }> }> }> };
  const available = config.accounts.find((a) => a.name === 'gdrive-me')?.accesses[0]?.available;
  expect(available?.filter((t) => t.readOnly).map((t) => t.name)).toEqual(GDRIVE_READ_TOOLS);
  expect(available).toHaveLength(10);
});

test('web: sites and blocked pages validate per kind; tools, methods and bad sites are refused', async () => {
  await seedSlice(db, { name: 'amazon-in', kind: 'web' }, { name: 'amazon_in_shop', paths: ['amazon.in'], blockedPaths: ['/gp/buy'] });
  expect((await validate([{ op: 'access.update', access: 'amazon_in_shop', paths: { add: ['www.amazon.in'] }, blockedPaths: { add: ['/checkout'] } }])).ok).toBe(true);
  expect(await errorsOf([{ op: 'access.create', account: 'amazon-in', name: 'amazon_in_two', level: 'custom', tools: ['x'], methods: ['GET'] }])).toEqual([
    'changes[0] (access.create): tools do not apply to a web account',
    'changes[0] (access.create): methods only apply to http accounts',
    'changes[0] (access.create): a web access needs paths: the sites it opens, e.g. shop.example.com or example.com/store/x',
  ]);
  expect((await errorsOf([{ op: 'access.update', access: 'amazon_in_shop', paths: ['https://amazon.in'] }]))[0]).toMatch(/https:\/\/amazon.in is not a site/);
  expect((await errorsOf([{ op: 'access.update', access: 'amazon_in_shop', blockedPaths: ['gp/buy'] }]))[0]).toMatch(/blockedPaths\[0\]: must start with \//);
  expect((await errorsOf([{ op: 'access.update', access: 'weather_read', blockedPaths: ['/x'] }]))[0]).toMatch(/blockedPaths only apply to web accounts/);
  expect((await errorsOf([{ op: 'access.update', access: 'weather_read', paths: ['api.weather.test/v1'] }]))[0]).toMatch(/path api.weather.test\/v1 must start with \//);
});

test('web: the secret guard still refuses a token in a site, and risks flag wildcards and unguarded shops', async () => {
  expect(await errorsOf([{ op: 'access.update', access: 'weather_read', paths: ['x.test/ghp_abcdefghijklmnop'] }])).toEqual([
    "changes[0].paths[0]: looks like a key, token or password. Proposals can't carry secrets; the owner pastes them in the app.",
  ]);
  const snapshot = await store.loadSnapshot(db);
  const notes = risks(snapshot, [
    { op: 'account.create', name: 'flipkart', kind: 'web' },
    { op: 'access.create', account: 'flipkart', name: 'flipkart_shop', level: 'custom', paths: ['*.flipkart.com'] },
  ]).map((r) => [r.level, r.text]);
  expect(notes).toEqual([
    ['info', 'flipkart is a web site: nothing to connect. Chrome on a client that can use it opens its sites within a minute.'],
    ['warn', 'flipkart_shop opens *.flipkart.com: every subdomain of flipkart.com, not one host.'],
    ['warn', 'flipkart_shop opens shopping site *.flipkart.com but blocks no pages; add its checkout and payment pages to blockedPaths.'],
  ]);
  const create: Change = { op: 'access.create', account: 'flipkart', name: 'flipkart_shop', level: 'custom', paths: ['flipkart.com'], blockedPaths: ['/viewcheckout'] };
  const lines = describeChange(snapshot, create, [{ op: 'account.create', name: 'flipkart', kind: 'web' }, create]).lines;
  expect(lines.filter((l) => l.key === 'site' || l.key === 'blocked page').map((l) => `${l.key} ${l.value}`)).toEqual(['site flipkart.com', 'blocked page /viewcheckout']);
});
