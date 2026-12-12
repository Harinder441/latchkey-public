import { refreshAuthorization } from '@modelcontextprotocol/sdk/client/auth.js';
import type { OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js';
import type { Deps } from '../app.js';
import { decryptCredential, encryptCredential } from '../crypto.js';
import * as store from '../db.js';
import type { SlicePatch } from '../db.js';
import type { Credential, GrantedSlice } from '../types.js';
import { googleScopes, googleServer } from './google.js';
import type { OAuthServer } from './mcp-oauth.js';

const REFRESH_MARGIN_MS = 60_000;

export async function freshCredential(deps: Deps, granted: GrantedSlice): Promise<Credential> {
  if (!granted.slice.credentialEnc) throw new Error(`slice ${granted.slice.name} is not connected`);
  const credential = decryptCredential(granted.slice.credentialEnc, deps.env.masterKey);
  if (credential.type !== 'oauth' || !credential.expiresAt || credential.expiresAt - Date.now() > REFRESH_MARGIN_MS) return credential;
  return refresh(deps, granted, credential);
}

export function oauthServerFor(deps: Deps, granted: GrantedSlice, clientInfo: unknown): OAuthServer | null {
  return googleScopes(granted.account.kind) ? googleServer(deps.env) : ((clientInfo as OAuthServer | undefined) ?? null);
}

async function refresh(deps: Deps, granted: GrantedSlice, credential: Extract<Credential, { type: 'oauth' }>): Promise<Credential> {
  try {
    const server = oauthServerFor(deps, granted, credential.clientInfo);
    if (!server) throw new Error('no OAuth client configured');
    if (!credential.refreshToken) throw new Error('no refresh token');
    const tokens = await refreshAuthorization(server.authServerUrl, {
      ...(server.metadata ? { metadata: server.metadata } : {}),
      ...(server.resource ? { resource: server.resource } : {}),
      clientInformation: server.client,
      refreshToken: credential.refreshToken,
      fetchFn: deps.fetch,
    });
    const next = oauthCredential(tokens, credential.clientInfo);
    await saveCredential(deps, granted.slice.id, next);
    return next;
  } catch (error) {
    const message = `token refresh failed: ${(error as Error).message}`.slice(0, 300);
    await store.updateSlice(deps.db, granted.slice.id, { status: 'reconnect', lastError: message });
    throw new Error(`slice ${granted.slice.name} needs reconnect (${message})`);
  }
}

export function oauthCredential(tokens: OAuthTokens, clientInfo?: unknown): Credential {
  return {
    type: 'oauth',
    accessToken: tokens.access_token,
    ...(tokens.refresh_token ? { refreshToken: tokens.refresh_token } : {}),
    ...(tokens.expires_in ? { expiresAt: Date.now() + tokens.expires_in * 1000 } : {}),
    ...(clientInfo ? { clientInfo } : {}),
  };
}

export async function saveCredential(deps: Deps, sliceId: string, credential: Credential, patch: SlicePatch = {}): Promise<void> {
  const expiresAt = credential.type === 'oauth' && credential.expiresAt ? new Date(credential.expiresAt) : null;
  await store.updateSlice(deps.db, sliceId, { ...patch, credentialEnc: encryptCredential(credential, deps.env.masterKey), expiresAt, status: 'ok', lastError: null });
}
