import { exchangeAuthorization, startAuthorization } from '@modelcontextprotocol/sdk/client/auth.js';
import { Hono } from 'hono';
import { googleGrantProblem } from '../access.js';
import { requireAdmin } from '../admin/auth.js';
import { MessagePage } from '../admin/pages.js';
import type { Deps } from '../app.js';
import { errorText, refreshToolsCache } from '../connectors/index.js';
import { randomToken } from '../crypto.js';
import * as store from '../db.js';
import type { SlicePatch } from '../db.js';
import { googleScopes, googleServer, withOfflineAccess } from './google.js';
import { registerWithMcpServer, type OAuthServer } from './mcp-oauth.js';
import { oauthCredential, oauthServerFor, saveCredential } from './tokens.js';

export function oauthRoutes(deps: Deps): Hono {
  const { db, env } = deps;
  const redirectUri = `${env.publicUrl}/oauth/callback`;
  const routes = new Hono();

  routes.post('/:kind/start', requireAdmin(env), async (c) => {
    const form = await c.req.parseBody();
    const granted = await store.getSlice(db, String(form.slice ?? ''));
    if (!granted) return c.text('slice not found', 404);
    const back = `/admin/accounts/${encodeURIComponent(granted.account.name)}`;
    const kind = c.req.param('kind');
    let server: OAuthServer | null;
    let scope: string | undefined;
    const extra: Record<string, unknown> = {};
    try {
      const google = googleScopes(granted.account.kind);
      if (kind === 'google' && google) {
        server = googleServer(env);
        if (!server) return c.html(MessagePage({ title: 'Google is not set up', body: 'Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET (see README), redeploy, then connect again.', back }), 400);
        scope = granted.slice.level === 'write' || (granted.slice.level === 'custom' && granted.slice.scope === google.scopes.write) ? google.scopes.write : google.scopes.read;
        extra.patch = { scope, ...(scope === google.scopes.read ? { tools: google.readTools } : {}) };
      } else if (kind === 'mcp' && granted.account.kind === 'mcp' && granted.account.config.url) {
        const registered = await registerWithMcpServer(deps.fetch, granted.account.config.url, redirectUri);
        server = registered.server;
        scope = granted.slice.scope || registered.scope;
        extra.server = server;
      } else {
        return c.text(`cannot start ${kind} OAuth for a ${granted.account.kind} account`, 400);
      }
      const state = randomToken();
      const { authorizationUrl, codeVerifier } = await startAuthorization(server.authServerUrl, {
        ...(server.metadata ? { metadata: server.metadata } : {}),
        ...(server.resource ? { resource: server.resource } : {}),
        ...(scope ? { scope } : {}),
        clientInformation: server.client,
        redirectUrl: redirectUri,
        state,
      });
      await store.saveOAuthState(db, state, granted.slice.id, codeVerifier, extra);
      return c.redirect((kind === 'google' ? withOfflineAccess(authorizationUrl) : authorizationUrl).toString());
    } catch (error) {
      return c.html(MessagePage({ title: 'Could not start sign-in', body: errorText(error), back }), 502);
    }
  });

  // No session check: SameSite=Strict cookies are not sent on the provider's cross-site redirect; the one-time state is the guard.
  routes.get('/callback', async (c) => {
    const { state, code, error } = c.req.query();
    const saved = state ? await store.takeOAuthState(db, state) : null;
    if (!saved) return c.html(MessagePage({ title: 'Sign-in link expired', body: 'This sign-in was already used or is older than 15 minutes. Press Connect again.', back: '/admin' }), 400);
    const granted = await store.getSlice(db, saved.sliceId);
    if (!granted) return c.text('slice not found', 404);
    const back = `/admin/accounts/${encodeURIComponent(granted.account.name)}`;
    if (error || !code) return c.html(MessagePage({ title: 'Sign-in cancelled', body: `The provider answered: ${error ?? 'no code'}`, back }), 400);
    try {
      const server = oauthServerFor(deps, granted, saved.extra.server);
      if (!server) throw new Error('no OAuth client configured');
      const tokens = await exchangeAuthorization(server.authServerUrl, {
        ...(server.metadata ? { metadata: server.metadata } : {}),
        ...(server.resource ? { resource: server.resource } : {}),
        clientInformation: server.client,
        authorizationCode: code,
        codeVerifier: saved.verifier,
        redirectUri,
        fetchFn: deps.fetch,
      });
      const patch = (saved.extra.patch ?? {}) as SlicePatch;
      if (googleScopes(granted.account.kind)) {
        const problem = googleGrantProblem(patch.scope, tokens.scope);
        if (problem) throw new Error(problem);
      }
      await saveCredential(deps, granted.slice.id, oauthCredential(tokens, saved.extra.server), patch);
      await store.writeAudit(db, { clientId: null, sliceId: granted.slice.id, door: 'admin', action: 'slice.connect', ok: true, detail: 'oauth' });
      if (granted.account.kind === 'mcp') await refreshToolsCache(deps, granted.slice.id).catch(() => undefined);
      return c.html(MessagePage({ title: `${granted.slice.name} connected`, body: 'Tokens saved (encrypted).', back, backLabel: `Back to ${granted.account.label || granted.account.name}`, ok: true }));
    } catch (failure) {
      const message = errorText(failure);
      await store.updateSlice(db, granted.slice.id, { status: 'error', lastError: `connect failed: ${message}` });
      await store.writeAudit(db, { clientId: null, sliceId: granted.slice.id, door: 'admin', action: 'slice.connect', ok: false, detail: message });
      return c.html(MessagePage({ title: 'Connect failed', body: message, back }), 502);
    }
  });

  return routes;
}
