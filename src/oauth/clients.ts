import { createHash, hkdfSync, randomBytes } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import type { Deps } from '../app.js';
import * as store from '../db.js';

export const SCOPE = 'latchkey';
const TTL = { request: 600, code: 60, access: 3600, refresh: 2592000, app: 2592000 };
const REGISTER_LIMIT = { max: 10, windowSeconds: 3600 };

interface App {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
}

export interface PendingRequest {
  appId: string;
  appName: string;
  redirectUri: string;
  codeChallenge: string;
  state?: string;
  resource: string;
}

type Code = Omit<PendingRequest, 'state'> & { clientId: string };

interface Grant {
  appId: string;
  clientId: string;
  resource: string;
}

export class OAuthError extends Error {
  constructor(
    public error: string,
    description: string,
    public status = 400,
  ) {
    super(description);
  }
}

const randomId = (bytes = 32) => randomBytes(bytes).toString('base64url');
const sha256 = (value: string) => createHash('sha256').update(value).digest('base64url');

// Form and query parsers can yield arrays or objects; only plain strings may reach the store.
const strings = (params: Record<string, unknown> = {}) =>
  Object.fromEntries(Object.entries(params).filter(([, value]) => typeof value === 'string')) as Record<string, string>;

const parseUrl = (value: string) => {
  try {
    return new URL(value);
  } catch {
    return null;
  }
};

const isLoopback = (url: URL) => url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);

export const redirectUriMatches = (registered: string, given: string | undefined) => {
  if (!given) return false;
  if (registered === given) return true;
  const a = parseUrl(registered);
  const b = parseUrl(given);
  if (!a || !b || !isLoopback(a) || !isLoopback(b)) return false;
  return a.hostname === b.hostname && a.pathname === b.pathname && a.search === b.search && a.hash === b.hash && a.username === b.username && a.password === b.password;
};

export function clientOAuth(deps: Deps) {
  const { db } = deps;
  const publicUrl = deps.env.publicUrl;
  const key = new Uint8Array(hkdfSync('sha256', deps.env.masterKey, Buffer.alloc(0), 'latchkey-client-oauth', 32));
  const urls = {
    resource: `${publicUrl}/mcp`,
    issuer: `${publicUrl}/mcp/oauth`,
    authorize: `${publicUrl}/mcp/oauth/authorize`,
    token: `${publicUrl}/mcp/oauth/token`,
    register: `${publicUrl}/mcp/oauth/register`,
    resourceMetadata: `${publicUrl}/.well-known/oauth-protected-resource/mcp`,
    consent: (requestId: string) => `${publicUrl}/admin/approvals/connect/${requestId}`,
  };

  const protectedResourceMetadata = () => ({
    resource: urls.resource,
    authorization_servers: [urls.issuer],
    scopes_supported: [SCOPE],
    bearer_methods_supported: ['header'],
  });

  const authorizationServerMetadata = () => ({
    issuer: urls.issuer,
    authorization_endpoint: urls.authorize,
    token_endpoint: urls.token,
    registration_endpoint: urls.register,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    scopes_supported: [SCOPE],
    authorization_response_iss_parameter_supported: true,
  });

  const registerApp = async (body: Record<string, unknown> = {}) => {
    const since = new Date(Date.now() - REGISTER_LIMIT.windowSeconds * 1000);
    if ((await store.oauthCountSince(db, 'app', since)) >= REGISTER_LIMIT.max) {
      throw new OAuthError('rate_limited', 'Too many client registrations, try again later', 429);
    }
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || !redirectUris.length) {
      throw new OAuthError('invalid_redirect_uri', 'redirect_uris is required');
    }
    for (const uri of redirectUris) {
      const url = typeof uri === 'string' ? parseUrl(uri) : null;
      if (!url || (url.protocol !== 'https:' && !isLoopback(url))) {
        throw new OAuthError('invalid_redirect_uri', `Unsupported redirect_uri: ${String(uri)}`);
      }
    }
    const app: App = {
      client_id: `lkapp_${randomId(16)}`,
      client_name: String(body.client_name || 'Unknown app').slice(0, 100),
      redirect_uris: redirectUris as string[],
    };
    await store.oauthPut(db, 'app', app.client_id, app, TTL.app);
    return {
      ...app,
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      client_id_issued_at: Math.floor(Date.now() / 1000),
    };
  };

  const startAuthorization = async (params: Record<string, unknown>) => {
    const query = strings(params);
    const app = query.client_id ? await store.oauthGet<App>(db, 'app', query.client_id) : null;
    if (!app) throw new OAuthError('invalid_client', 'Unknown client_id');
    if (!app.redirect_uris.some((uri) => redirectUriMatches(uri, query.redirect_uri))) {
      throw new OAuthError('invalid_request', 'redirect_uri is not registered for this client');
    }
    if (query.response_type !== 'code') throw new OAuthError('unsupported_response_type', 'response_type must be code');
    if (!query.code_challenge || query.code_challenge_method !== 'S256') {
      throw new OAuthError('invalid_request', 'PKCE with S256 is required');
    }
    if (query.resource && query.resource !== urls.resource) throw new OAuthError('invalid_target', 'Unknown resource');
    const requestId = randomId(24);
    const request: PendingRequest = {
      appId: app.client_id,
      appName: app.client_name,
      redirectUri: query.redirect_uri!,
      codeChallenge: query.code_challenge,
      state: query.state,
      resource: urls.resource,
    };
    await store.oauthPut(db, 'request', requestId, request, TTL.request);
    return requestId;
  };

  const getRequest = async (requestId: string) => {
    const request = await store.oauthGet<PendingRequest>(db, 'request', requestId);
    if (!request) throw new OAuthError('invalid_request', "This request expired or doesn't exist", 404);
    return request;
  };

  const takeRequest = async (requestId: string) => {
    const request = await store.oauthTake<PendingRequest>(db, 'request', requestId);
    if (!request) throw new OAuthError('invalid_request', "This request expired or doesn't exist", 404);
    return request;
  };

  const buildRedirect = (redirectUri: string, params: Record<string, string | undefined>) => {
    const url = new URL(redirectUri);
    for (const [name, value] of Object.entries({ ...params, iss: urls.issuer })) {
      if (value !== undefined) url.searchParams.set(name, value);
    }
    return url.toString();
  };

  const isLiveClient = async (clientId: string) => {
    const access = await store.loadClientAccess(db, clientId);
    return !!access && !access.client.revokedAt;
  };

  const approve = async (requestId: string, clientId: string) => {
    await getRequest(requestId);
    if (!(await isLiveClient(clientId))) throw new OAuthError('invalid_request', 'Pick a latchkey client that exists and is not revoked');
    const { state, ...request } = await takeRequest(requestId);
    const code = randomId();
    const stored: Code = { ...request, clientId };
    await store.oauthPut(db, 'code', code, stored, TTL.code);
    return buildRedirect(request.redirectUri, { code, state });
  };

  const deny = async (requestId: string) => {
    const request = await takeRequest(requestId);
    return buildRedirect(request.redirectUri, { error: 'access_denied', state: request.state });
  };

  const issueTokens = async (grant: Grant) => {
    const accessToken = await new SignJWT({ client_id: grant.appId, scope: SCOPE })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer(urls.issuer)
      .setAudience(grant.resource)
      .setSubject(grant.clientId)
      .setIssuedAt()
      .setExpirationTime(`${TTL.access}s`)
      .sign(key);
    const refreshToken = randomId();
    await store.oauthPut(db, 'refresh', sha256(refreshToken), grant, TTL.refresh);
    await store.oauthExtend(db, 'app', grant.appId, TTL.app);
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: TTL.access,
      refresh_token: refreshToken,
      scope: SCOPE,
    };
  };

  const checkResource = (body: Record<string, string>, grant: { resource: string }) => {
    if (body.resource && body.resource !== grant.resource) {
      throw new OAuthError('invalid_target', 'resource does not match the authorization');
    }
  };

  const exchangeToken = async (params: Record<string, unknown>) => {
    const body = strings(params);
    if (body.grant_type === 'authorization_code') {
      const code = body.code ? await store.oauthTake<Code>(db, 'code', body.code) : null;
      if (!code || code.appId !== body.client_id || code.redirectUri !== body.redirect_uri) {
        throw new OAuthError('invalid_grant', 'Invalid authorization code');
      }
      if (!body.code_verifier || sha256(body.code_verifier) !== code.codeChallenge) {
        throw new OAuthError('invalid_grant', 'PKCE verification failed');
      }
      checkResource(body, code);
      return issueTokens({ appId: code.appId, clientId: code.clientId, resource: code.resource });
    }
    if (body.grant_type === 'refresh_token') {
      const grant = body.refresh_token ? await store.oauthTake<Grant>(db, 'refresh', sha256(body.refresh_token)) : null;
      if (!grant || grant.appId !== body.client_id) throw new OAuthError('invalid_grant', 'Invalid refresh token');
      checkResource(body, grant);
      if (!(await isLiveClient(grant.clientId))) throw new OAuthError('invalid_grant', 'This client was revoked');
      return issueTokens(grant);
    }
    throw new OAuthError('unsupported_grant_type', 'grant_type must be authorization_code or refresh_token');
  };

  const verifyAccessToken = async (token: string): Promise<string> => {
    try {
      const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'], issuer: urls.issuer, audience: urls.resource });
      if (!payload.sub) throw new Error('no subject');
      return String(payload.sub);
    } catch {
      throw new OAuthError('invalid_token', 'Invalid or expired access token', 401);
    }
  };

  return {
    urls,
    protectedResourceMetadata,
    authorizationServerMetadata,
    registerApp,
    startAuthorization,
    getRequest,
    approve,
    deny,
    exchangeToken,
    verifyAccessToken,
  };
}
