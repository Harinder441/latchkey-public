import type { Env } from '../env.js';
import type { AccountKind } from '../types.js';
import type { OAuthServer } from './mcp-oauth.js';

export const GMAIL_SCOPES = {
  read: 'https://www.googleapis.com/auth/gmail.readonly',
  write: 'https://www.googleapis.com/auth/gmail.modify',
} as const;

export const GMAIL_READ_TOOLS = ['search', 'read'];

export const GDRIVE_SCOPES = {
  read: 'https://www.googleapis.com/auth/drive.readonly',
  write: 'https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/documents https://www.googleapis.com/auth/spreadsheets',
} as const;

export const GDRIVE_READ_TOOLS = ['search', 'list_folder', 'read', 'list_sheets', 'read_sheet'];

export type GoogleKind = 'gmail' | 'gdrive';

const GOOGLE_KINDS: Record<GoogleKind, { scopes: { read: string; write: string }; readTools: string[] }> = {
  gmail: { scopes: GMAIL_SCOPES, readTools: GMAIL_READ_TOOLS },
  gdrive: { scopes: GDRIVE_SCOPES, readTools: GDRIVE_READ_TOOLS },
};

export function googleScopes(kind: AccountKind): { scopes: { read: string; write: string }; readTools: string[] } | null {
  return kind === 'gmail' || kind === 'gdrive' ? GOOGLE_KINDS[kind] : null;
}

export function googleServer(env: Env): OAuthServer | null {
  if (!env.googleClientId || !env.googleClientSecret) return null;
  return {
    authServerUrl: 'https://accounts.google.com',
    metadata: {
      issuer: 'https://accounts.google.com',
      authorization_endpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
      token_endpoint: 'https://oauth2.googleapis.com/token',
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_post'],
    },
    client: { client_id: env.googleClientId, client_secret: env.googleClientSecret },
  };
}

export function withOfflineAccess(url: URL): URL {
  url.searchParams.set('access_type', 'offline');
  url.searchParams.set('prompt', 'consent');
  return url;
}
