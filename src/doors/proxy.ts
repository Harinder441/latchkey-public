import { Hono } from 'hono';
import { authenticate, canProxy, findGranted, proxyTarget } from '../access.js';
import type { Deps } from '../app.js';
import { errorText } from '../connectors/index.js';
import { markSliceUsed, sliceExists, writeAudit } from '../db.js';
import { freshCredential } from '../oauth/tokens.js';
import type { Credential } from '../types.js';

const DROP_REQUEST = ['authorization', 'proxy-authorization', 'cookie', 'host', 'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'upgrade', 'forwarded', 'x-real-ip'];
const DROP_REQUEST_PREFIX = /^(x-forwarded-|x-vercel-|cf-)/;
// fetch already decoded the body, so the upstream encoding and length no longer describe it.
const DROP_RESPONSE = ['set-cookie', 'content-encoding', 'content-length', 'transfer-encoding', 'connection'];

export function proxyRoutes(deps: Deps): Hono {
  const routes = new Hono();
  routes.all('/:slice/*', async (c) => {
    const access = await authenticate(deps, c.req.header('authorization'));
    if (!access) return c.json({ error: 'unauthorized' }, 401, { 'WWW-Authenticate': 'Bearer' });
    const name = c.req.param('slice');
    const url = new URL(c.req.url);
    const raw = /^\/proxy\/([^/]+)(.*)$/.exec(url.pathname);
    if (!raw || raw[1] !== name) return c.json({ error: 'slice name must not be encoded' }, 400);
    const rest = raw[2]!;
    const method = c.req.method.toUpperCase();
    const action = `${method} ${rest || '/'}`;
    const granted = findGranted(access, name);
    if (!granted) {
      if (!(await sliceExists(deps.db, name))) {
        await writeAudit(deps.db, { clientId: access.client.id, sliceId: null, door: 'proxy', action: `${name} ${action}`, ok: false, detail: 'unknown slice' });
        return c.json({ error: 'unknown slice' }, 404);
      }
      await writeAudit(deps.db, { clientId: access.client.id, sliceId: null, door: 'proxy', action: `${name} ${action}`, ok: false, detail: 'not granted' });
      return c.json({ error: 'not granted' }, 403);
    }
    const audit = (ok: boolean, detail: string) => writeAudit(deps.db, { clientId: access.client.id, sliceId: granted.slice.id, door: 'proxy', action, ok, detail });
    if (!canProxy(granted, method, rest || '/')) {
      await audit(false, 'refused by slice policy');
      return c.json({ error: `${method} ${rest || '/'} is not allowed on ${name}` }, 403);
    }
    const { baseUrl, keyHeader, keyQuery } = granted.account.config;
    if (!baseUrl) return c.json({ error: `account ${granted.account.name} has no base url` }, 500);

    const target = proxyTarget(baseUrl, rest, url.search);
    if (!target) {
      await audit(false, 'target leaves the base url');
      return c.json({ error: 'target leaves the base url' }, 403);
    }

    let upstream: Response;
    let key: string;
    try {
      key = proxyKey(await freshCredential(deps, granted));
      const headers = new Headers(c.req.raw.headers);
      for (const header of [...headers.keys()]) if (DROP_REQUEST.includes(header) || DROP_REQUEST_PREFIX.test(header)) headers.delete(header);
      if (keyQuery) target.searchParams.set(keyQuery, key);
      else if (keyHeader) headers.set(keyHeader, key);
      else headers.set('authorization', `Bearer ${key}`);
      const body = method === 'GET' || method === 'HEAD' ? undefined : await c.req.arrayBuffer();
      upstream = await deps.fetch(target, { method, headers, body, redirect: 'manual' });
    } catch (error) {
      await audit(false, errorText(error));
      return c.json({ error: 'upstream request failed' }, 502);
    }
    await Promise.all([markSliceUsed(deps.db, granted.slice.id), audit(upstream.ok, String(upstream.status))]);
    const headers = new Headers(upstream.headers);
    for (const header of DROP_RESPONSE) headers.delete(header);
    for (const [header, value] of [...headers]) if (value.includes(key) || value.includes(encodeURIComponent(key))) headers.delete(header);
    return new Response(upstream.body, { status: upstream.status, headers });
  });
  return routes;
}

function proxyKey(credential: Credential): string {
  if (credential.type === 'apiKey') return credential.key;
  if (credential.type === 'bearer') return credential.token;
  if (credential.type === 'oauth') return credential.accessToken;
  throw new Error(`credential type ${credential.type} cannot be sent by the proxy`);
}
