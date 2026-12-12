import { Hono } from 'hono';
import { authenticate, browserPolicy } from '../access.js';
import type { Deps } from '../app.js';
import { sha256 } from '../crypto.js';
import { writeAudit } from '../db.js';

export function browserRoutes(deps: Deps): Hono {
  const routes = new Hono();
  routes.get('/', async (c) => {
    const access = await authenticate(deps, c.req.header('authorization'));
    if (!access) return c.json({ error: 'unauthorized' }, 401, { 'WWW-Authenticate': 'Bearer' });
    const policy = browserPolicy(access);
    const body = JSON.stringify(policy, null, 2);
    const etag = `"${sha256(body)}"`;
    if (c.req.header('if-none-match') === etag) return c.body(null, 304, { ETag: etag });
    await writeAudit(deps.db, { clientId: access.client.id, sliceId: null, door: 'browser', action: 'policy', ok: true, detail: `${policy.URLAllowlist.length} allowed, ${policy.URLBlocklist.length - 1} blocked` });
    return c.body(body, 200, { 'Content-Type': 'application/json', ETag: etag, 'Cache-Control': 'no-store' });
  });
  return routes;
}
