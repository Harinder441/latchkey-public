import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { Deps } from '../app.js';
import { randomToken, sha256 } from '../crypto.js';
import * as store from '../db.js';
import type { Env } from '../env.js';
import { NoPasskeyPage, PasskeyPage } from './pages.js';

const SESSION_COOKIE = 'lk_session';
const CHALLENGE_COOKIE = 'lk_challenge';
const SESSION_MS = 12 * 60 * 60 * 1000;
const CHALLENGE_MS = 5 * 60 * 1000;
const STEPUP_COOKIE = 'lk_stepup';
const STEPUP_MS = 2 * 60 * 1000;

export function safeEqual(a: string, b: string): boolean {
  return timingSafeEqual(Buffer.from(sha256(a), 'hex'), Buffer.from(sha256(b), 'hex'));
}

function mac(secret: string, payload: string): string {
  return createHmac('sha256', secret).update(payload).digest('base64url');
}

export function signToken(secret: string, purpose: string, data: string, ttlMs: number, now = Date.now()): string {
  const payload = `${purpose}.${data}.${now + ttlMs}`;
  return `${payload}.${mac(secret, payload)}`;
}

export function readToken(secret: string, purpose: string, token: string | undefined, now = Date.now()): string | null {
  const parts = (token ?? '').split('.');
  if (parts.length !== 4) return null;
  const [kind, data, expires, signature] = parts as [string, string, string, string];
  if (kind !== purpose || !(Number(expires) > now)) return null;
  return safeEqual(signature, mac(secret, `${kind}.${data}.${expires}`)) ? data : null;
}

export function isAdmin(c: Context, env: Env): boolean {
  return readToken(env.sessionSecret, 'session', getCookie(c, SESSION_COOKIE)) !== null;
}

export function sameOrigin(c: Context, env: Env): boolean {
  return c.req.method === 'GET' || c.req.method === 'HEAD' || c.req.header('origin') === env.publicUrl;
}

export function requireAdmin(env: Env): MiddlewareHandler {
  return async (c, next) => {
    if (!sameOrigin(c, env)) return c.text('bad origin', 403);
    if (!isAdmin(c, env)) return c.req.method === 'GET' ? c.redirect(`/admin/login?next=${encodeURIComponent(c.req.path)}`) : c.text('login required', 401);
    await next();
  };
}

const cookieOptions = { httpOnly: true, secure: true, sameSite: 'Strict', path: '/' } as const;

function startSession(c: Context, env: Env): void {
  setCookie(c, SESSION_COOKIE, signToken(env.sessionSecret, 'session', 'admin', SESSION_MS), { ...cookieOptions, maxAge: SESSION_MS / 1000 });
}

function saveChallenge(c: Context, env: Env, challenge: string): void {
  setCookie(c, CHALLENGE_COOKIE, signToken(env.sessionSecret, 'challenge', challenge, CHALLENGE_MS), { ...cookieOptions, path: '/admin', maxAge: CHALLENGE_MS / 1000 });
}

function takeChallenge(c: Context, env: Env): string | null {
  const challenge = readToken(env.sessionSecret, 'challenge', getCookie(c, CHALLENGE_COOKIE));
  deleteCookie(c, CHALLENGE_COOKIE, { ...cookieOptions, path: '/admin' });
  return challenge;
}

const fromBase64Url = (text: string) => new Uint8Array(Buffer.from(text, 'base64url'));

export function passkeyRoutes(deps: Deps): Hono {
  const { db, env } = deps;
  const rpID = new URL(env.publicUrl).hostname;
  const routes = new Hono();

  routes.use('*', async (c, next) => (sameOrigin(c, env) ? next() : c.text('bad origin', 403)));

  async function setupAllowed(c: Context): Promise<boolean> {
    if (isAdmin(c, env)) return true;
    return safeEqual(c.req.query('token') ?? '', env.adminSetupToken) && (await store.listPasskeys(db)).length === 0;
  }

  routes.get('/setup', async (c) => ((await setupAllowed(c)) ? c.html(PasskeyPage({ mode: 'setup' })) : c.text('setup token required, or a passkey already exists', 403)));

  routes.post('/setup/options', async (c) => {
    if (!(await setupAllowed(c))) return c.text('forbidden', 403);
    const passkeys = await store.listPasskeys(db);
    const options = await generateRegistrationOptions({
      rpName: 'latchkey',
      rpID,
      userName: 'admin',
      userID: new TextEncoder().encode('admin'),
      attestationType: 'none',
      excludeCredentials: passkeys.map((p) => ({ id: p.id, ...(p.transports ? { transports: p.transports } : {}) })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    });
    saveChallenge(c, env, options.challenge);
    return c.json(options);
  });

  routes.post('/setup/verify', async (c) => {
    if (!(await setupAllowed(c))) return c.text('forbidden', 403);
    const challenge = takeChallenge(c, env);
    if (!challenge) return c.text('challenge expired, try again', 400);
    try {
      const result = await verifyRegistrationResponse({ response: await c.req.json(), expectedChallenge: challenge, expectedOrigin: env.publicUrl, expectedRPID: rpID });
      if (!result.verified) return c.text('passkey not verified', 400);
      const { credential } = result.registrationInfo;
      await store.addPasskey(db, {
        id: credential.id,
        publicKey: Buffer.from(credential.publicKey).toString('base64url'),
        counter: credential.counter,
        transports: credential.transports ?? null,
      });
      await store.writeAudit(db, { clientId: null, sliceId: null, door: 'admin', action: 'passkey.add', ok: true });
      startSession(c, env);
      return c.json({ ok: true });
    } catch (error) {
      return c.text(`passkey not verified: ${(error as Error).message}`, 400);
    }
  });

  routes.get('/login', async (c) => c.html((await store.listPasskeys(db)).length ? PasskeyPage({ mode: 'login' }) : NoPasskeyPage()));

  routes.post('/login/options', async (c) => {
    const passkeys = await store.listPasskeys(db);
    if (!passkeys.length) return c.text('No passkey is registered yet. Use your setup link to create one.', 409);
    const options = await generateAuthenticationOptions({
      rpID,
      userVerification: 'preferred',
      allowCredentials: passkeys.map((p) => ({ id: p.id, ...(p.transports ? { transports: p.transports } : {}) })),
    });
    saveChallenge(c, env, options.challenge);
    return c.json(options);
  });

  routes.post('/login/verify', async (c) => {
    const challenge = takeChallenge(c, env);
    if (!challenge) return c.text('challenge expired, try again', 400);
    const response = await c.req.json();
    const passkey = (await store.listPasskeys(db)).find((p) => p.id === response?.id);
    if (!passkey) return c.text('unknown passkey', 400);
    try {
      const result = await verifyAuthenticationResponse({
        response,
        expectedChallenge: challenge,
        expectedOrigin: env.publicUrl,
        expectedRPID: rpID,
        credential: { id: passkey.id, publicKey: fromBase64Url(passkey.publicKey), counter: passkey.counter, ...(passkey.transports ? { transports: passkey.transports } : {}) },
      });
      if (!result.verified) return c.text('passkey not verified', 400);
      await store.updatePasskeyCounter(db, passkey.id, result.authenticationInfo.newCounter);
      startSession(c, env);
      return c.json({ ok: true });
    } catch (error) {
      return c.text(`passkey not verified: ${(error as Error).message}`, 400);
    }
  });

  routes.post('/logout', (c) => {
    deleteCookie(c, SESSION_COOKIE, cookieOptions);
    return c.redirect('/admin/login');
  });

  return routes;
}

export const approvalBinding = (proposalId: string, changes: unknown, hash: string) => sha256(proposalId + JSON.stringify(changes) + hash);

// The signed challenge itself commits to the approved changes, so an assertion can't be replayed for other changes.
const stepUpChallenge = (nonce: string, binding: string) => createHash('sha256').update(`${nonce}|${binding}`).digest();

export async function stepUpOptions(c: Context, deps: Deps, binding: string) {
  const passkeys = await store.listPasskeys(deps.db);
  if (!passkeys.length) return null;
  const nonce = randomToken();
  const options = await generateAuthenticationOptions({
    rpID: new URL(deps.env.publicUrl).hostname,
    userVerification: 'required',
    allowCredentials: passkeys.map((p) => ({ id: p.id, ...(p.transports ? { transports: p.transports } : {}) })),
    challenge: new Uint8Array(stepUpChallenge(nonce, binding)),
  });
  setCookie(c, STEPUP_COOKIE, signToken(deps.env.sessionSecret, 'stepup', nonce, STEPUP_MS), { ...cookieOptions, path: '/admin/approvals', maxAge: STEPUP_MS / 1000 });
  return options;
}

export async function verifyStepUp(c: Context, deps: Deps, binding: string, response: unknown): Promise<string | null> {
  const nonce = readToken(deps.env.sessionSecret, 'stepup', getCookie(c, STEPUP_COOKIE));
  deleteCookie(c, STEPUP_COOKIE, { ...cookieOptions, path: '/admin/approvals' });
  if (!nonce || typeof response !== 'object' || response === null) return null;
  const passkey = (await store.listPasskeys(deps.db)).find((p) => p.id === (response as { id?: unknown }).id);
  if (!passkey) return null;
  try {
    const result = await verifyAuthenticationResponse({
      response: response as Parameters<typeof verifyAuthenticationResponse>[0]['response'],
      expectedChallenge: stepUpChallenge(nonce, binding).toString('base64url'),
      expectedOrigin: deps.env.publicUrl,
      expectedRPID: new URL(deps.env.publicUrl).hostname,
      credential: { id: passkey.id, publicKey: fromBase64Url(passkey.publicKey), counter: passkey.counter, ...(passkey.transports ? { transports: passkey.transports } : {}) },
      requireUserVerification: true,
    });
    if (!result.verified) return null;
    await store.updatePasskeyCounter(deps.db, passkey.id, result.authenticationInfo.newCounter);
    return passkey.id;
  } catch {
    return null;
  }
}
