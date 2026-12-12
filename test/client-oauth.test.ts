import { createHash } from 'node:crypto';
import { beforeAll, beforeEach, expect, test } from 'vitest';
import { signToken } from '../src/admin/auth.js';
import * as store from '../src/db.js';
import type { Db } from '../src/db.js';
import { OAuthError, clientOAuth } from '../src/oauth/clients.js';
import { seedClient, testApp, testDb, testEnv } from './helpers.js';
import { softAuthenticator } from './webauthn.js';

let db: Db;
let reset: () => Promise<void>;
beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

const verifier = 'v'.repeat(64);
const challenge = createHash('sha256').update(verifier).digest('base64url');
const oauth = () => clientOAuth(testApp(db).deps);

async function codeFor(clientId: string) {
  const app = await oauth().registerApp({ client_name: 'ChatGPT', redirect_uris: ['https://chatgpt.com/connector/oauth/cb'] });
  const requestId = await oauth().startAuthorization({ client_id: app.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/cb', response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', state: 's1' });
  const redirect = new URL(await oauth().approve(requestId, clientId));
  return { app, code: redirect.searchParams.get('code')!, redirect };
}

test('register refuses bad redirect uris and rate-limits at 10 an hour', async () => {
  await expect(oauth().registerApp({})).rejects.toMatchObject({ error: 'invalid_redirect_uri' });
  await expect(oauth().registerApp({ redirect_uris: ['http://evil.test/cb'] })).rejects.toMatchObject({ error: 'invalid_redirect_uri' });
  expect((await oauth().registerApp({ redirect_uris: ['http://127.0.0.1:3000/cb'] })).client_id).toMatch(/^lkapp_/);
  for (let i = 0; i < 9; i++) await oauth().registerApp({ redirect_uris: ['https://a.test/cb'] });
  await expect(oauth().registerApp({ redirect_uris: ['https://a.test/cb'] })).rejects.toMatchObject({ error: 'rate_limited', status: 429 });
});

test('authorize needs a registered redirect uri and PKCE S256', async () => {
  const app = await oauth().registerApp({ redirect_uris: ['https://chatgpt.com/cb'] });
  const base = { client_id: app.client_id, redirect_uri: 'https://chatgpt.com/cb', response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256' };
  await expect(oauth().startAuthorization({ ...base, client_id: 'nope' })).rejects.toMatchObject({ error: 'invalid_client' });
  await expect(oauth().startAuthorization({ ...base, redirect_uri: 'https://other.test/cb' })).rejects.toMatchObject({ error: 'invalid_request' });
  await expect(oauth().startAuthorization({ ...base, code_challenge_method: 'plain' })).rejects.toMatchObject({ error: 'invalid_request' });
  await expect(oauth().startAuthorization({ ...base, resource: 'https://elsewhere.test/mcp' })).rejects.toMatchObject({ error: 'invalid_target' });
  expect(await oauth().startAuthorization(base)).toMatch(/^[A-Za-z0-9_-]{20,}$/);
});

test('tokens: PKCE checked, code single use, refresh rotates, revoking the client kills both', async () => {
  await seedClient(db, 'chatgpt-web');
  const { app, code, redirect } = await codeFor('chatgpt-web');
  expect(redirect.searchParams.get('state')).toBe('s1');
  expect(redirect.searchParams.get('iss')).toBe(`${testEnv.publicUrl}/mcp/oauth`);
  const wrong = await codeFor('chatgpt-web');
  await expect(oauth().exchangeToken({ grant_type: 'authorization_code', code: wrong.code, code_verifier: 'wrong', client_id: wrong.app.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/cb' })).rejects.toMatchObject({ error: 'invalid_grant' });
  const tokens = await oauth().exchangeToken({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: app.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/cb' });
  expect(tokens).toMatchObject({ token_type: 'Bearer', expires_in: 3600, scope: 'latchkey' });
  expect(await oauth().verifyAccessToken(tokens.access_token)).toBe('chatgpt-web');
  await expect(oauth().exchangeToken({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: app.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/cb' })).rejects.toMatchObject({ error: 'invalid_grant' });

  const next = await oauth().exchangeToken({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: app.client_id });
  await expect(oauth().exchangeToken({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: app.client_id })).rejects.toMatchObject({ error: 'invalid_grant' });
  expect(await store.countRefreshTokens(db, 'chatgpt-web')).toBe(1);

  await store.revokeClient(db, 'chatgpt-web');
  await expect(oauth().exchangeToken({ grant_type: 'refresh_token', refresh_token: next.refresh_token, client_id: app.client_id })).rejects.toMatchObject({ error: 'invalid_grant' });
});

test('approve refuses an unknown or revoked latchkey client; deny returns access_denied', async () => {
  const app = await oauth().registerApp({ redirect_uris: ['https://chatgpt.com/cb'] });
  const start = () => oauth().startAuthorization({ client_id: app.client_id, redirect_uri: 'https://chatgpt.com/cb', response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', state: 'x' });
  await expect(oauth().approve(await start(), 'ghost')).rejects.toBeInstanceOf(OAuthError);
  const denied = new URL(await oauth().deny(await start()));
  expect([denied.searchParams.get('error'), denied.searchParams.get('state')]).toEqual(['access_denied', 'x']);
});

const form = (body: Record<string, string>) => ({ method: 'POST', body: new URLSearchParams(body), headers: { 'content-type': 'application/x-www-form-urlencoded' } });

test('metadata is published where ChatGPT looks for it', async () => {
  const { app } = testApp(db);
  const pr = await (await app.request('/.well-known/oauth-protected-resource/mcp')).json();
  expect(pr).toMatchObject({ resource: `${testEnv.publicUrl}/mcp`, authorization_servers: [`${testEnv.publicUrl}/mcp/oauth`] });
  expect((await app.request('/.well-known/oauth-protected-resource')).status).toBe(200);
  const as = await (await app.request('/.well-known/oauth-authorization-server/mcp/oauth')).json();
  expect(as).toMatchObject({ issuer: `${testEnv.publicUrl}/mcp/oauth`, code_challenge_methods_supported: ['S256'], registration_endpoint: `${testEnv.publicUrl}/mcp/oauth/register` });
});

test('/mcp: 401 points at the metadata; an OAuth token works on /mcp only', async () => {
  await seedClient(db, 'chatgpt-web');
  const { app } = testApp(db);
  const none = await app.request('/mcp', { method: 'POST', body: '{}' });
  expect(none.headers.get('www-authenticate')).toBe(`Bearer resource_metadata="${testEnv.publicUrl}/.well-known/oauth-protected-resource/mcp", scope="latchkey"`);

  const reg = await (await app.request('/mcp/oauth/register', { method: 'POST', body: JSON.stringify({ client_name: 'ChatGPT', redirect_uris: ['https://chatgpt.com/cb'] }), headers: { 'content-type': 'application/json' } })).json();
  const authorize = await app.request(`/mcp/oauth/authorize?${new URLSearchParams({ client_id: reg.client_id, redirect_uri: 'https://chatgpt.com/cb', response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', state: 's' })}`);
  expect(authorize.status).toBe(200);
  const requestId = /\/admin\/approvals\/connect\/([A-Za-z0-9_-]+)/.exec(await authorize.text())![1]!;
  const code = new URL(await oauth().approve(requestId, 'chatgpt-web')).searchParams.get('code')!;
  const tokens = await (await app.request('/mcp/oauth/token', form({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: 'https://chatgpt.com/cb' }))).json();

  const list = await app.request('/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), headers: { authorization: `Bearer ${tokens.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' } });
  expect(list.status).toBe(200);
  expect((await app.request('/proxy/anything/x', { headers: { authorization: `Bearer ${tokens.access_token}` } })).status).toBe(401);

  await store.revokeClient(db, 'chatgpt-web');
  const after = await app.request('/mcp', { method: 'POST', body: '{}', headers: { authorization: `Bearer ${tokens.access_token}` } });
  expect(after.status).toBe(401);
});

test('token endpoint errors are OAuth JSON', async () => {
  const res = await testApp(db).app.request('/mcp/oauth/token', form({ grant_type: 'password' }));
  expect(res.status).toBe(400);
  expect(await res.json()).toMatchObject({ error: 'unsupported_grant_type' });
});

const session = () => `lk_session=${signToken(testEnv.sessionSecret, 'session', 'admin', 60_000)}`;
const json = (path: string, body: unknown, cookie = '') =>
  testApp(db).app.request(path, { method: 'POST', body: JSON.stringify(body), headers: { origin: testEnv.publicUrl, 'content-type': 'application/json', cookie: [session(), cookie].filter(Boolean).join('; ') } });

async function pendingRequest() {
  const app = await oauth().registerApp({ client_name: 'ChatGPT <b>x</b>', redirect_uris: ['https://chatgpt.com/cb'] });
  return { app, requestId: await oauth().startAuthorization({ client_id: app.client_id, redirect_uri: 'https://chatgpt.com/cb', response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', state: 'st' }) };
}

test('consent page needs a session, escapes the app name and lists live clients', async () => {
  await seedClient(db, 'chatgpt-web');
  await seedClient(db, 'old');
  await store.revokeClient(db, 'old');
  const { requestId } = await pendingRequest();
  const anon = await testApp(db).app.request(`/admin/approvals/connect/${requestId}`);
  expect(anon.headers.get('location')).toBe(`/admin/login?next=${encodeURIComponent(`/admin/approvals/connect/${requestId}`)}`);
  const page = await (await testApp(db).app.request(`/admin/approvals/connect/${requestId}`, { headers: { cookie: session() } })).text();
  expect(page).toContain('ChatGPT &lt;b&gt;x&lt;/b&gt;');
  expect(page).toContain('chatgpt.com');
  expect(page).toContain('value="chatgpt-web"');
  expect(page).not.toContain('value="old"');
});

test('approve needs a fresh passkey bound to the request and the chosen client', async () => {
  await seedClient(db, 'chatgpt-web');
  await seedClient(db, 'mac');
  const auth = softAuthenticator('latchkey.test', testEnv.publicUrl);
  await store.addPasskey(db, auth.passkey);
  const { requestId } = await pendingRequest();
  const base = `/admin/approvals/connect/${requestId}`;

  const options = await json(`${base}/options`, { clientId: 'chatgpt-web' });
  const { challenge: ch, userVerification } = await options.json();
  expect(userVerification).toBe('required');
  const cookie = options.headers.get('set-cookie')!.split(';')[0]!;
  const swapped = await json(`${base}/approve`, { clientId: 'mac', response: auth.assert(ch) }, cookie);
  expect(swapped.status).toBe(403);

  const again = await json(`${base}/options`, { clientId: 'chatgpt-web' });
  const ok = await json(`${base}/approve`, { clientId: 'chatgpt-web', response: auth.assert((await again.json()).challenge) }, again.headers.get('set-cookie')!.split(';')[0]!);
  const { redirect } = await ok.json();
  expect(new URL(redirect).searchParams.get('code')).toBeTruthy();
  expect((await store.listAudit(db)).some((a) => a.action === 'client.oauth.connect' && a.clientId === 'chatgpt-web')).toBe(true);
});
