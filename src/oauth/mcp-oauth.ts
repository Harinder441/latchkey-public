import { discoverOAuthServerInfo, registerClient } from '@modelcontextprotocol/sdk/client/auth.js';
import type { AuthorizationServerMetadata, OAuthClientInformationMixed } from '@modelcontextprotocol/sdk/shared/auth.js';

export interface OAuthServer {
  authServerUrl: string;
  metadata?: AuthorizationServerMetadata;
  client: OAuthClientInformationMixed;
  resource?: string;
}

export async function registerWithMcpServer(fetchFn: typeof fetch, mcpUrl: string, redirectUri: string): Promise<{ server: OAuthServer; scope?: string }> {
  const info = await discoverOAuthServerInfo(mcpUrl, { fetchFn });
  const metadata = info.authorizationServerMetadata;
  const client = await registerClient(info.authorizationServerUrl, {
    ...(metadata ? { metadata } : {}),
    clientMetadata: {
      client_name: 'latchkey',
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    },
    fetchFn,
  });
  const scope = info.resourceMetadata?.scopes_supported?.join(' ');
  return {
    server: {
      authServerUrl: info.authorizationServerUrl,
      client,
      ...(metadata ? { metadata } : {}),
      ...(info.resourceMetadata?.resource ? { resource: info.resourceMetadata.resource } : {}),
    },
    ...(scope ? { scope } : {}),
  };
}
