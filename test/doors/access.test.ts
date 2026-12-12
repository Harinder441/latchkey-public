import { expect, test } from 'vitest';
import { allowedTools, canCheckout, canUseConfig, canProxy, googleGrantProblem, splitToolName, toolName } from '../../src/access.js';
import type { Account, ClientAccess, GrantedSlice, Slice } from '../../src/types.js';

function granted(kind: Account['kind'], slice: Partial<Slice> = {}): GrantedSlice {
  return {
    account: { id: 'a', name: 'acc', kind, label: '', config: {} },
    slice: {
      id: 's', accountId: 'a', name: 'acc_all', level: 'custom', scope: '', tools: null, methods: null, paths: null, blockedPaths: null, credentialEnc: null,
      toolsCache: null, status: 'ok', lastError: null, expiresAt: null, lastUsedAt: null, ...slice,
    },
  };
}

const tools = [{ name: 'search', inputSchema: { type: 'object' as const } }, { name: 'send', inputSchema: { type: 'object' as const } }];

test('allowedTools applies the allowlist, null means all', () => {
  expect(allowedTools(granted('gmail'), tools).map((t) => t.name)).toEqual(['search', 'send']);
  expect(allowedTools(granted('gmail', { tools: ['search'] }), tools).map((t) => t.name)).toEqual(['search']);
});

test('canProxy defaults http slices to GET/HEAD and honours explicit methods', () => {
  expect(canProxy(granted('http'), 'GET', '/x')).toBe(true);
  expect(canProxy(granted('http'), 'HEAD', '/x')).toBe(true);
  expect(canProxy(granted('http'), 'POST', '/x')).toBe(false);
  expect(canProxy(granted('http', { methods: ['GET', 'POST'] }), 'post', '/x')).toBe(true);
  expect(canProxy(granted('mcp'), 'GET', '/x')).toBe(false);
});

test('canProxy path patterns: segment prefix, * suffix, no dot segments', () => {
  const g = granted('http', { paths: ['/v1/users', '/files/*'] });
  expect(canProxy(g, 'GET', '/v1/users')).toBe(true);
  expect(canProxy(g, 'GET', '/v1/users/42')).toBe(true);
  expect(canProxy(g, 'GET', '/v1/usersecret')).toBe(false);
  expect(canProxy(g, 'GET', '/files/a.txt')).toBe(true);
  expect(canProxy(g, 'GET', '/admin')).toBe(false);
  expect(canProxy(g, 'GET', '/v1/users/../admin')).toBe(false);
  expect(canProxy(g, 'GET', '/v1/users/%2e%2e/admin')).toBe(false);
  expect(canProxy(g, 'GET', '/v1/users/%zz')).toBe(false);
});

test('canCheckout is for secret slices only', () => {
  expect(canCheckout(granted('secret'))).toBe(true);
  expect(canCheckout(granted('http'))).toBe(false);
});

test('splitToolName picks the longest granted slice prefix', () => {
  const access: ClientAccess = {
    client: { id: 'mac', label: '', keyHash: '', configAccess: 'none', revokedAt: null, lastSeenAt: null },
    granted: [granted('mcp', { name: 'a' }), granted('mcp', { name: 'a__b' })],
  };
  expect(toolName('a', 'x')).toBe('a__x');
  expect(splitToolName(access, 'a__b__x')?.granted.slice.name).toBe('a__b');
  expect(splitToolName(access, 'a__b__x')?.tool).toBe('x');
  expect(splitToolName(access, 'a__y')?.tool).toBe('y');
  expect(splitToolName(access, 'z__y')).toBeNull();
});

test('proxyTarget keeps the request on the base origin and path', async () => {
  const { proxyTarget } = await import('../../src/access.js');
  expect(String(proxyTarget('https://api.test/v1', '/users', '?a=1'))).toBe('https://api.test/v1/users?a=1');
  expect(proxyTarget('https://api.test/v1', 'fo/x', '')).toBeNull();
  expect(proxyTarget('https://api.test', '.evil.com/x', '')).toBeNull();
  expect(proxyTarget('https://api.test/v1', '/../admin', '')).toBeNull();
});

test('canUseConfig ranks none < read < propose and refuses revoked clients', () => {
  const client = (configAccess: 'none' | 'read' | 'propose', revokedAt: Date | null = null) => ({ id: 'c', label: '', keyHash: '', configAccess, revokedAt, lastSeenAt: null });
  expect(canUseConfig(client('none'), 'read')).toBe(false);
  expect(canUseConfig(client('read'), 'read')).toBe(true);
  expect(canUseConfig(client('read'), 'propose')).toBe(false);
  expect(canUseConfig(client('propose'), 'propose')).toBe(true);
  expect(canUseConfig(client('propose', new Date()), 'read')).toBe(false);
});

const A = 'https://www.googleapis.com/auth/';
test('google grant guard: read refuses any write scope, every access refuses a missing scope', () => {
  expect(googleGrantProblem(`${A}drive.readonly`, `${A}drive.readonly`)).toBeNull();
  expect(googleGrantProblem(`${A}drive.readonly`, `${A}drive.readonly ${A}documents`)).toMatch(/more than read-only/);
  expect(googleGrantProblem(`${A}drive.readonly`, `${A}drive`)).toMatch(/more than read-only/);
  expect(googleGrantProblem(`${A}drive.readonly`, `${A}drive.readonly ${A}gmail.modify`)).toMatch(/more than read-only/);
  expect(googleGrantProblem(`${A}drive.readonly ${A}documents`, `${A}drive.readonly`)).toMatch(/documents/);
  expect(googleGrantProblem(`${A}gmail.readonly`, `${A}gmail.readonly ${A}calendar.readonly`)).toBeNull();
  expect(googleGrantProblem(`${A}gmail.modify`, `${A}gmail.readonly`)).toMatch(/gmail\.modify/);
  expect(googleGrantProblem(`${A}gmail.readonly`, undefined)).toBeNull();
});
