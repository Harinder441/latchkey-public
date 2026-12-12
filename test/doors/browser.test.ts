import { beforeAll, beforeEach, expect, test } from 'vitest';
import { browserPolicy, parseWebEntry } from '../../src/access.js';
import * as store from '../../src/db.js';
import type { Db } from '../../src/db.js';
import { applyChanges, validateChanges } from '../../src/proposals.js';
import type { Change } from '../../src/types.js';
import { seedClient, seedSlice, testApp, testDb } from '../helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

const HARDENING_KEYS = [
  'BrowserSignin',
  'SyncDisabled',
  'PasswordManagerEnabled',
  'AutofillCreditCardEnabled',
  'AutofillAddressEnabled',
  'PaymentMethodQueryEnabled',
  'IncognitoModeAvailability',
  'BrowserGuestModeEnabled',
  'BrowserAddPersonEnabled',
  'RemoteDebuggingAllowed',
  'ExtensionInstallBlocklist',
  'ExtensionInstallAllowlist',
];
const BROWSER_PAGES = ['chrome://policy', 'chrome://version', 'about:blank', 'chrome-extension://fcoeoabgfenejglbffodgkkbkcdhcgfn'];

async function site(name: string, paths: string[], blockedPaths: string[] | null = null, client = 'chrome') {
  const row = await seedSlice(db, { name, kind: 'web' }, { name: name.replace(/-/g, '_'), paths, blockedPaths });
  if (client) await store.setGrant(db, client, row.id, true);
  return row;
}

const fetchPolicy = (key?: string, headers: Record<string, string> = {}) =>
  testApp(db).app.request('/browser-policy', { headers: { ...(key ? { Authorization: `Bearer ${key}` } : {}), ...headers } });

test('policy compiles only the granted web accesses, plus the hardening keys', async () => {
  const key = await seedClient(db, 'chrome');
  await site('dev-stores', ['admin.shopify.com/store/demo-dev', 'demo-dev.shop.test']);
  await site('other-store', ['other.shop.test'], null, '');
  const api = await seedSlice(db, { name: 'api', kind: 'http', config: { baseUrl: 'https://api.test' } }, { name: 'api_read', paths: ['/v1'] });
  await store.setGrant(db, 'chrome', api.id, true);

  const res = await fetchPolicy(key);
  expect(res.status).toBe(200);
  expect(res.headers.get('cache-control')).toBe('no-store');
  const policy = await res.json();
  expect(policy.URLBlocklist).toEqual(['*']);
  expect(policy.URLAllowlist).toEqual(['.admin.shopify.com/store/demo-dev', '.demo-dev.shop.test', ...BROWSER_PAGES]);
  expect(Object.keys(policy)).toEqual(['URLBlocklist', 'URLAllowlist', ...HARDENING_KEYS]);
  expect(policy.ExtensionInstallBlocklist).toEqual(['*']);
  expect(policy.ExtensionInstallAllowlist).toEqual(['fcoeoabgfenejglbffodgkkbkcdhcgfn']);

  await store.setGrant(db, 'chrome', (await store.listSlices(db)).find((g) => g.slice.name === 'dev_stores')!.slice.id, false);
  expect((await (await fetchPolicy(key)).json()).URLAllowlist).toEqual(BROWSER_PAGES);
});

test('every blocked page is written in the host form of each allow it covers, so Chrome ranks the block higher', async () => {
  const key = await seedClient(db, 'chrome');
  await site('amazon-in', ['amazon.in', 'www.amazon.in'], ['/gp/buy', '/checkout']);
  await site('flipkart', ['*.flipkart.com'], ['/viewcheckout']);
  await site('flipkart-www', ['www.flipkart.com/s']);
  await site('local', ['127.0.0.1:8080', 'localhost']);

  const policy = await (await fetchPolicy(key)).json();
  expect(policy.URLAllowlist.slice(0, 6)).toEqual(['.amazon.in', '.www.amazon.in', 'flipkart.com', '.www.flipkart.com/s', '127.0.0.1:8080', '.localhost']);
  expect(policy.URLBlocklist).toEqual([
    '*',
    '.amazon.in/gp/buy',
    '.amazon.in/checkout',
    '.www.amazon.in/gp/buy',
    '.www.amazon.in/checkout',
    'flipkart.com/viewcheckout',
    '.www.flipkart.com/viewcheckout',
  ]);
});

test('a client without web grants gets the hardening keys and * only', async () => {
  const key = await seedClient(db, 'mac');
  await site('amazon-in', ['amazon.in'], ['/gp/buy'], '');
  const policy = await (await fetchPolicy(key)).json();
  expect(policy.URLBlocklist).toEqual(['*']);
  expect(policy.URLAllowlist).toEqual(BROWSER_PAGES);
  for (const name of HARDENING_KEYS) expect(policy).toHaveProperty(name);
});

test('no key, a wrong key or a revoked client gets 401', async () => {
  const key = await seedClient(db, 'chrome');
  expect((await fetchPolicy()).status).toBe(401);
  expect((await fetchPolicy(`${key}x`)).status).toBe(401);
  expect((await fetchPolicy('lk_ghost_secretsecretsecret')).status).toBe(401);
  await store.revokeClient(db, 'chrome');
  expect((await fetchPolicy(key)).status).toBe(401);
  expect(await store.listAudit(db)).toEqual([]);
});

test('ETag lets the sync job skip unchanged policies; only a sent policy is audited', async () => {
  const key = await seedClient(db, 'chrome');
  await site('claude-ai', ['claude.ai']);
  const first = await fetchPolicy(key);
  const etag = first.headers.get('etag')!;
  expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
  const same = await fetchPolicy(key, { 'If-None-Match': etag });
  expect(same.status).toBe(304);
  await site('localhost', ['localhost']);
  expect((await fetchPolicy(key, { 'If-None-Match': etag })).status).toBe(200);
  expect((await store.listAudit(db)).map((a) => [a.door, a.action, a.clientId, a.detail])).toEqual([
    ['browser', 'policy', 'chrome', '6 allowed, 0 blocked'],
    ['browser', 'policy', 'chrome', '5 allowed, 0 blocked'],
  ]);
});

test('a proposed web site applies ready to use and reaches the new client', async () => {
  await seedClient(db, 'mac');
  const changes: Change[] = [
    { op: 'client.create', id: 'server-chrome', label: 'Chrome on server' },
    { op: 'account.create', name: 'amazon-in', kind: 'web', label: 'amazon.in' },
    { op: 'access.create', account: 'amazon-in', name: 'amazon_in_shop', level: 'custom', paths: ['amazon.in', 'www.amazon.in'], blockedPaths: ['/gp/buy'] },
    { op: 'grant.add', client: 'server-chrome', access: 'amazon_in_shop' },
  ];
  expect(validateChanges(await store.loadSnapshot(db), changes)).toEqual({ ok: true, changes });
  const { deps } = testApp(db);
  const { results, newKeys } = await applyChanges(deps, changes);
  expect(results.some((result) => result.needsConnect)).toBe(false);
  const slice = (await store.listSlices(db)).find((g) => g.slice.name === 'amazon_in_shop')!.slice;
  expect([slice.status, slice.level, slice.paths, slice.blockedPaths]).toEqual(['ok', 'custom', ['amazon.in', 'www.amazon.in'], ['/gp/buy']]);

  const policy = await (await fetchPolicy(newKeys[0]!.key)).json();
  expect(policy.URLAllowlist.slice(0, 2)).toEqual(['.amazon.in', '.www.amazon.in']);
  expect(policy.URLBlocklist).toEqual(['*', '.amazon.in/gp/buy', '.www.amazon.in/gp/buy']);
});

test('site entries: host[/path] without scheme, *. for subdomains, no wildcards elsewhere', () => {
  expect(parseWebEntry('admin.shopify.com/store/demo-dev')).toEqual({ subdomains: false, host: 'admin.shopify.com', path: '/store/demo-dev' });
  expect(parseWebEntry('*.flipkart.com')).toEqual({ subdomains: true, host: 'flipkart.com', path: '' });
  expect(parseWebEntry('localhost:3000')).toEqual({ subdomains: false, host: 'localhost:3000', path: '' });
  for (const bad of ['https://amazon.in', '*', '*.com', 'com', 'amazon.*', 'amazon.in/../x', 'Amazon.in', 'amazon.in/a b', 'a.b/*']) expect(parseWebEntry(bad)).toBeNull();
  expect(browserPolicy({ client: { id: 'c', label: '', keyHash: '', configAccess: 'none', revokedAt: null, lastSeenAt: null }, granted: [] }).URLBlocklist).toEqual(['*']);
});
