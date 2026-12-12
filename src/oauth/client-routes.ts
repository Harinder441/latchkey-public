import { Hono, type Context } from 'hono';
import type { Deps } from '../app.js';
import { OAuthError, clientOAuth } from './clients.js';

const fail = (c: Context, error: unknown) => {
  if (error instanceof OAuthError) return c.json({ error: error.error, error_description: error.message }, error.status as 400);
  throw error;
};

async function params(c: Context): Promise<Record<string, unknown>> {
  const type = c.req.header('content-type') ?? '';
  if (type.includes('application/json')) return (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
  return Object.fromEntries((await c.req.formData().catch(() => new FormData())).entries());
}

export function wellKnownRoutes(deps: Deps): Hono {
  const oauth = clientOAuth(deps);
  const routes = new Hono();
  for (const path of ['/oauth-protected-resource', '/oauth-protected-resource/mcp']) routes.get(path, (c) => c.json(oauth.protectedResourceMetadata()));
  for (const path of ['/oauth-authorization-server', '/oauth-authorization-server/mcp/oauth']) routes.get(path, (c) => c.json(oauth.authorizationServerMetadata()));
  return routes;
}

export function clientOAuthRoutes(deps: Deps): Hono {
  const oauth = clientOAuth(deps);
  const routes = new Hono();
  routes.post('/register', async (c) => {
    try {
      return c.json(await oauth.registerApp(await params(c)), 201);
    } catch (error) {
      return fail(c, error);
    }
  });
  routes.get('/authorize', async (c) => {
    try {
      const requestId = await oauth.startAuthorization(c.req.query());
      const target = `/admin/approvals/connect/${requestId}`;
      // The SameSite=Strict session cookie is left off a navigation started on another site, so hop through a same-site page.
      return c.html(`<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=${target}"><title>latchkey</title><p><a href="${target}">Continue to latchkey</a></p>`);
    } catch (error) {
      return fail(c, error);
    }
  });
  routes.post('/token', async (c) => {
    c.header('Cache-Control', 'no-store');
    try {
      return c.json(await oauth.exchangeToken(await params(c)));
    } catch (error) {
      return fail(c, error);
    }
  });
  return routes;
}
