import { Hono } from 'hono';
import { authenticate, canCheckout, findGranted } from '../access.js';
import type { Deps } from '../app.js';
import { errorText } from '../connectors/index.js';
import { markSliceUsed, writeAudit } from '../db.js';
import { freshCredential } from '../oauth/tokens.js';

export function secretRoutes(deps: Deps): Hono {
  const routes = new Hono();
  routes.get('/:slice', async (c) => {
    const access = await authenticate(deps, c.req.header('authorization'));
    if (!access) return c.json({ error: 'unauthorized' }, 401, { 'WWW-Authenticate': 'Bearer' });
    const granted = findGranted(access, c.req.param('slice'));
    if (!granted || !canCheckout(granted)) {
      await writeAudit(deps.db, { clientId: access.client.id, sliceId: granted?.slice.id ?? null, door: 'secret', action: 'checkout', ok: false, detail: 'not granted' });
      return c.json({ error: 'not granted' }, 403);
    }
    const audit = (ok: boolean, detail?: string) =>
      writeAudit(deps.db, { clientId: access.client.id, sliceId: granted.slice.id, door: 'secret', action: 'checkout', ok, ...(detail ? { detail } : {}) });
    let value: string;
    try {
      const credential = await freshCredential(deps, granted);
      if (credential.type !== 'secret') throw new Error(`slice holds a ${credential.type} credential, not a secret`);
      value = credential.value;
    } catch (error) {
      await audit(false, errorText(error));
      return c.json({ error: errorText(error) }, 500);
    }
    await Promise.all([markSliceUsed(deps.db, granted.slice.id), audit(true)]);
    return c.json({ value }, 200, { 'Cache-Control': 'no-store' });
  });
  return routes;
}
