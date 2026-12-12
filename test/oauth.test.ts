import { beforeAll, beforeEach, expect, test } from 'vitest';
import { signToken } from '../src/admin/auth.js';
import { decryptCredential } from '../src/crypto.js';
import * as store from '../src/db.js';
import type { Db } from '../src/db.js';
import { GDRIVE_READ_TOOLS, GDRIVE_SCOPES } from '../src/oauth/google.js';
import { freshCredential } from '../src/oauth/tokens.js';
import { fakeFetch, seedSlice, testApp, testDb, testEnv, type FetchHandler } from './helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

const headers = { origin: testEnv.publicUrl, cookie: `lk_session=${signToken(testEnv.sessionSecret, 'session', 'admin', 60_000)}` };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

async function start(kind: 'google' | 'mcp', form: Record<string, string>, handler: FetchHandler = () => json({}, 404)) {
  const fetchFn = fakeFetch(handler);
  const res = await testApp(db, fetchFn).app.request(`/oauth/${kind}/start`, { method: 'POST', body: new URLSearchParams(form), headers });
  return { res, fetchFn, location: new URL(res.headers.get('location') ?? 'about:blank') };
}

test('google start needs an admin session', async () => {
  const slice = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' });
  const res = await testApp(db).app.request('/oauth/google/start', { method: 'POST', body: new URLSearchParams({ slice: slice.id }), headers: { origin: testEnv.publicUrl } });
  expect(res.status).toBe(401);
});

test('google connect: consent URL asks for offline read-only access, callback stores encrypted tokens', async () => {
  const slice = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' });
  const { res, location } = await start('google', { slice: slice.id });
  expect(res.status).toBe(302);
  expect(location.origin + location.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
  expect(Object.fromEntries(location.searchParams)).toMatchObject({
    scope: 'https://www.googleapis.com/auth/gmail.readonly',
    access_type: 'offline',
    prompt: 'consent',
    code_challenge_method: 'S256',
    redirect_uri: 'https://latchkey.test/oauth/callback',
    client_id: 'google-client',
  });

  const tokenFetch = fakeFetch(() => json({ access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600, token_type: 'Bearer' }));
  const callback = await testApp(db, tokenFetch).app.request(`/oauth/callback?state=${location.searchParams.get('state')}&code=the-code`);
  expect(callback.status).toBe(200);
  expect(await callback.text()).not.toContain('at-1');

  const [call] = tokenFetch.calls;
  expect(call?.url).toBe('https://oauth2.googleapis.com/token');
  const sent = new URLSearchParams(String(call?.init.body));
  expect(sent.get('code')).toBe('the-code');
  expect(sent.get('client_secret')).toBe('google-secret');
  expect(sent.get('code_verifier')).toBeTruthy();

  const saved = (await store.getSlice(db, slice.id))!.slice;
  expect(saved).toMatchObject({ status: 'ok', scope: 'https://www.googleapis.com/auth/gmail.readonly', tools: ['search', 'read'] });
  expect(saved.credentialEnc).not.toContain('at-1');
  expect(decryptCredential(saved.credentialEnc!, testEnv.masterKey)).toMatchObject({ type: 'oauth', accessToken: 'at-1', refreshToken: 'rt-1' });
  expect(saved.expiresAt!.getTime()).toBeGreaterThan(Date.now() + 3500_000);

  const replay = await testApp(db, tokenFetch).app.request(`/oauth/callback?state=${location.searchParams.get('state')}&code=the-code`);
  expect(replay.status).toBe(400);
});

test('google connect asks for the scope of the access level, not a form field', async () => {
  const slice = await seedSlice(db, { name: 'gmail-me', kind: 'gmail' });
  expect((await start('google', { slice: slice.id, access: 'write' })).location.searchParams.get('scope')).toBe('https://www.googleapis.com/auth/gmail.readonly');
  await store.updateSlice(db, slice.id, { level: 'write' });
  const { location } = await start('google', { slice: slice.id });
  expect(location.searchParams.get('scope')).toBe('https://www.googleapis.com/auth/gmail.modify');
  await testApp(db, fakeFetch(() => json({ access_token: 'at', expires_in: 3600, token_type: 'Bearer' }))).app.request(
    `/oauth/callback?state=${location.searchParams.get('state')}&code=c`,
  );
  expect((await store.getSlice(db, slice.id))!.slice.tools).toBeNull();
});

test('expired oauth credential is refreshed and saved; the old refresh token is kept', async () => {
  const slice = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { credential: { type: 'oauth', accessToken: 'old', refreshToken: 'rt', expiresAt: Date.now() - 1 } });
  const fetchFn = fakeFetch(() => json({ access_token: 'new', expires_in: 3600, token_type: 'Bearer' }));
  const { deps } = testApp(db, fetchFn);

  const credential = await freshCredential(deps, (await store.getSlice(db, slice.id))!);

  expect(credential).toMatchObject({ type: 'oauth', accessToken: 'new', refreshToken: 'rt' });
  expect(new URLSearchParams(String(fetchFn.calls[0]?.init.body)).get('grant_type')).toBe('refresh_token');
  const saved = (await store.getSlice(db, slice.id))!.slice;
  expect(decryptCredential(saved.credentialEnc!, testEnv.masterKey)).toMatchObject({ accessToken: 'new', refreshToken: 'rt' });
  expect(saved.expiresAt!.getTime()).toBeGreaterThan(Date.now());
});

test('a refused refresh marks the slice for reconnect and throws', async () => {
  const slice = await seedSlice(db, { name: 'gmail-work', kind: 'gmail' }, { credential: { type: 'oauth', accessToken: 'old', refreshToken: 'rt', expiresAt: Date.now() - 1 } });
  const { deps } = testApp(db, fakeFetch(() => json({ error: 'invalid_grant', error_description: 'Token has been expired or revoked.' }, 400)));

  await expect(freshCredential(deps, (await store.getSlice(db, slice.id))!)).rejects.toThrow(/needs reconnect/);
  const saved = (await store.getSlice(db, slice.id))!.slice;
  expect(saved.status).toBe('reconnect');
  expect(saved.lastError).toMatch(/expired or revoked/);
});

test('mcp oauth: discovery + dynamic registration, then the callback stores tokens with the client info', async () => {
  const slice = await seedSlice(db, { name: 'linear', kind: 'mcp', config: { url: 'https://mcp.linear.test/mcp' } });
  const auth = 'https://auth.linear.test';
  const handler: FetchHandler = (url, init) => {
    const { origin, pathname } = new URL(url);
    if (pathname.startsWith('/.well-known/oauth-protected-resource') && origin === 'https://mcp.linear.test')
      return json({ resource: 'https://mcp.linear.test/mcp', authorization_servers: [auth], scopes_supported: ['read'] });
    if (url === `${auth}/.well-known/oauth-authorization-server`)
      return json({ issuer: auth, authorization_endpoint: `${auth}/authorize`, token_endpoint: `${auth}/token`, registration_endpoint: `${auth}/register`, response_types_supported: ['code'], code_challenge_methods_supported: ['S256'] });
    if (url === `${auth}/register`) return json({ ...JSON.parse(String(init.body)), client_id: 'dyn-client' }, 201);
    if (url === `${auth}/token`) return json({ access_token: 'mcp-at', refresh_token: 'mcp-rt', expires_in: 600, token_type: 'Bearer' });
    return json({}, 404);
  };
  const { res, location } = await start('mcp', { slice: slice.id }, handler);
  expect(res.status).toBe(302);
  expect(location.origin + location.pathname).toBe(`${auth}/authorize`);
  expect(Object.fromEntries(location.searchParams)).toMatchObject({ client_id: 'dyn-client', scope: 'read', resource: 'https://mcp.linear.test/mcp' });

  const callback = await testApp(db, fakeFetch(handler)).app.request(`/oauth/callback?state=${location.searchParams.get('state')}&code=c1`);
  expect(callback.status).toBe(200);
  const credential = decryptCredential((await store.getSlice(db, slice.id))!.slice.credentialEnc!, testEnv.masterKey);
  expect(credential).toMatchObject({ type: 'oauth', accessToken: 'mcp-at', refreshToken: 'mcp-rt', clientInfo: { authServerUrl: auth, client: { client_id: 'dyn-client' } } });
});

test('a read slice refuses a Google token that carries write scopes (shared client with merged grants)', async () => {
  const slice = await seedSlice(db, { name: 'gmail-shared', kind: 'gmail' });
  const { location } = await start('google', { slice: slice.id });
  const wide = 'https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/calendar.readonly';
  const tokenFetch = fakeFetch(() => json({ access_token: 'at-w', refresh_token: 'rt-w', expires_in: 3600, token_type: 'Bearer', scope: wide }));

  const callback = await testApp(db, tokenFetch).app.request(`/oauth/callback?state=${location.searchParams.get('state')}&code=c`);

  expect(callback.status).toBe(502);
  const saved = (await store.getSlice(db, slice.id))!.slice;
  expect(saved.credentialEnc).toBeNull();
  expect(saved.status).toBe('error');
});

async function callback(state: string | null, scope?: string) {
  const tokenFetch = fakeFetch(() => json({ access_token: 'at-d', refresh_token: 'rt-d', expires_in: 3600, token_type: 'Bearer', ...(scope ? { scope } : {}) }));
  return testApp(db, tokenFetch).app.request(`/oauth/callback?state=${state}&code=c`);
}

test('gdrive read connect asks for drive.readonly and sets the read tools', async () => {
  const slice = await seedSlice(db, { name: 'gdrive-me', kind: 'gdrive' }, { name: 'gdrive_me_read' });
  const { res, location } = await start('google', { slice: slice.id });
  expect(res.status).toBe(302);
  expect(Object.fromEntries(location.searchParams)).toMatchObject({ scope: GDRIVE_SCOPES.read, access_type: 'offline', prompt: 'consent' });

  expect((await callback(location.searchParams.get('state'), GDRIVE_SCOPES.read)).status).toBe(200);
  expect((await store.getSlice(db, slice.id))!.slice).toMatchObject({ status: 'ok', scope: GDRIVE_SCOPES.read, tools: GDRIVE_READ_TOOLS });
});

test('gdrive write connect asks for both scopes and refuses a token without documents', async () => {
  const slice = await seedSlice(db, { name: 'gdrive-me', kind: 'gdrive' }, { name: 'gdrive_me_write' });
  await store.updateSlice(db, slice.id, { level: 'write' });
  const { location } = await start('google', { slice: slice.id });
  expect(location.searchParams.get('scope')).toBe(GDRIVE_SCOPES.write);

  expect((await callback(location.searchParams.get('state'), GDRIVE_SCOPES.read)).status).toBe(502);
  const saved = (await store.getSlice(db, slice.id))!.slice;
  expect(saved.credentialEnc).toBeNull();
  expect(saved.status).toBe('error');
  expect(saved.lastError).toMatch(/documents/);
});

test('a gdrive read access refuses a token that carries documents', async () => {
  const slice = await seedSlice(db, { name: 'gdrive-me', kind: 'gdrive' }, { name: 'gdrive_me_read' });
  const { location } = await start('google', { slice: slice.id });
  expect((await callback(location.searchParams.get('state'), GDRIVE_SCOPES.write)).status).toBe(502);
  expect((await store.getSlice(db, slice.id))!.slice.credentialEnc).toBeNull();
});

test('an expired gdrive credential refreshes against Google with the env client', async () => {
  const slice = await seedSlice(db, { name: 'gdrive-me', kind: 'gdrive' }, { credential: { type: 'oauth', accessToken: 'old', refreshToken: 'rt', expiresAt: Date.now() - 1 } });
  const fetchFn = fakeFetch(() => json({ access_token: 'new', expires_in: 3600, token_type: 'Bearer' }));

  const credential = await freshCredential(testApp(db, fetchFn).deps, (await store.getSlice(db, slice.id))!);

  expect(credential).toMatchObject({ type: 'oauth', accessToken: 'new' });
  expect(fetchFn.calls[0]?.url).toBe('https://oauth2.googleapis.com/token');
  expect(new URLSearchParams(String(fetchFn.calls[0]?.init.body)).get('client_id')).toBe('google-client');
});
