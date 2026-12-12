import { Hono } from 'hono';
import { adminRoutes } from './admin/routes.js';
import { browserRoutes } from './doors/browser.js';
import type { Db } from './db.js';
import { mcpRoutes } from './doors/mcp.js';
import { proxyRoutes } from './doors/proxy.js';
import { secretRoutes } from './doors/secret.js';
import type { Env } from './env.js';
import { clientOAuthRoutes, wellKnownRoutes } from './oauth/client-routes.js';
import { oauthRoutes } from './oauth/routes.js';

export interface Deps {
  db: Db;
  env: Env;
  fetch: typeof fetch;
}

export function createApp(deps: Deps): Hono {
  const app = new Hono();
  app.get('/', (c) => c.redirect('/admin'));
  app.get('/health', (c) => c.json({ ok: true }));
  app.get('/privacy', (c) =>
    c.html(
      '<!doctype html><meta charset="utf-8"><title>latchkey privacy</title><h1>latchkey privacy</h1><p>This latchkey is a self-hosted tool its owner uses to give their own agents scoped access to their own accounts. Google data is fetched only when the owner\'s agents ask for it, is not stored beyond encrypted OAuth tokens, and is never shared, sold or used for advertising. Contact: the person who runs this deployment.</p>',
    ),
  );
  app.route('/admin', adminRoutes(deps));
  app.route('/oauth', oauthRoutes(deps));
  app.route('/.well-known', wellKnownRoutes(deps));
  app.route('/mcp/oauth', clientOAuthRoutes(deps));
  app.route('/mcp', mcpRoutes(deps));
  app.route('/proxy', proxyRoutes(deps));
  app.route('/secret', secretRoutes(deps));
  app.route('/browser-policy', browserRoutes(deps));
  return app;
}
