import type { Deps } from './app.js';
import { hashMatches, parseClientKey } from './crypto.js';
import { loadClientAccess, touchClient } from './db.js';
import { clientOAuth } from './oauth/clients.js';
import type { Client, ClientAccess, GrantedSlice, Tool } from './types.js';

const TOUCH_EVERY_MS = 60_000;
const READ_METHODS = ['GET', 'HEAD'];
const CONFIG_RANK = { none: 0, read: 1, propose: 2 } as const;

export function canUseConfig(client: Client, need: 'read' | 'propose'): boolean {
  return !client.revokedAt && CONFIG_RANK[client.configAccess] >= CONFIG_RANK[need];
}

export async function authenticate(deps: Deps, authorization: string | undefined, options: { oauth?: boolean } = {}): Promise<ClientAccess | null> {
  const parsed = parseClientKey(authorization);
  let clientId = parsed?.clientId ?? null;
  if (!parsed && options.oauth) {
    const token = /^Bearer\s+(\S+)$/i.exec(authorization ?? '')?.[1];
    clientId = token ? await clientOAuth(deps).verifyAccessToken(token).catch(() => null) : null;
  }
  if (!clientId) return null;
  const access = await loadClientAccess(deps.db, clientId);
  if (!access || access.client.revokedAt || (parsed && !hashMatches(parsed.secret, access.client.keyHash))) return null;
  if (!access.client.lastSeenAt || Date.now() - access.client.lastSeenAt.getTime() > TOUCH_EVERY_MS) {
    void touchClient(deps.db, access.client.id).catch(() => {});
  }
  return access;
}

export function findGranted(access: ClientAccess, sliceName: string): GrantedSlice | null {
  return access.granted.find((g) => g.slice.name === sliceName) ?? null;
}

export function allowedTools(granted: GrantedSlice, tools: Tool[]): Tool[] {
  const allow = granted.slice.tools;
  return allow ? tools.filter((tool) => allow.includes(tool.name)) : tools;
}

export function canProxy(granted: GrantedSlice, method: string, path: string): boolean {
  if (granted.account.kind !== 'http') return false;
  if (!(granted.slice.methods ?? READ_METHODS).includes(method.toUpperCase())) return false;
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return false;
  }
  if (/(^|\/)\.\.?(\/|$)/.test(decoded) || decoded.includes('\\') || /%(2e|2f|5c)/i.test(decoded)) return false;
  if (decoded !== '/' && !decoded.startsWith('/')) return false;
  const patterns = granted.slice.paths;
  return !patterns || patterns.some((pattern) => pathMatches(pattern, decoded));
}

export function proxyTarget(baseUrl: string, rest: string, search: string): URL | null {
  const base = new URL(baseUrl);
  const target = new URL(baseUrl.replace(/\/$/, '') + rest + search);
  const basePath = base.pathname.replace(/\/$/, '');
  if (target.origin !== base.origin) return null;
  return target.pathname === basePath || target.pathname.startsWith(`${basePath}/`) ? target : null;
}

function pathMatches(pattern: string, path: string): boolean {
  if (pattern.endsWith('*')) return path.startsWith(pattern.slice(0, -1));
  const base = pattern.replace(/\/$/, '');
  return path === base || path.startsWith(`${base}/`);
}

const GOOGLE_WRITE_SCOPE = /mail\.google\.com|gmail\.(modify|compose|send|insert|settings)|auth\/(drive|drive\.file|documents|spreadsheets|presentations)(\s|$)/;

export function googleGrantProblem(requestedScope: string | undefined, grantedScope: string | undefined): string | null {
  if (!requestedScope || grantedScope === undefined) return null;
  if (!GOOGLE_WRITE_SCOPE.test(requestedScope) && GOOGLE_WRITE_SCOPE.test(grantedScope)) {
    return 'Google granted more than read-only access to this read access, so the token was discarded';
  }
  const granted = grantedScope.split(/\s+/);
  const missing = requestedScope.split(/\s+/).filter((scope) => scope && !granted.includes(scope));
  return missing.length ? `Google did not grant ${missing.map((scope) => scope.replace('https://www.googleapis.com/auth/', '')).join(', ')}; reconnect and tick every box` : null;
}

export interface WebEntry {
  subdomains: boolean;
  host: string;
  path: string;
}

const WEB_ENTRY = /^(\*\.)?((?:localhost|\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d{1,5})?)(\/[^\s?#*]*)?$/;
export const BLOCKED_PATH = /^\/[^\s?#*]*$/;

export function parseWebEntry(entry: string): WebEntry | null {
  const match = WEB_ENTRY.exec(entry);
  if (!match || /(^|\/)\.\.?(\/|$)/.test(match[3] ?? '')) return null;
  return { subdomains: !!match[1], host: match[2]!, path: match[3] ?? '' };
}

const CLAUDE_EXTENSION = 'fcoeoabgfenejglbffodgkkbkcdhcgfn';
const BROWSER_PAGES = ['chrome://policy', 'chrome://version', 'about:blank', `chrome-extension://${CLAUDE_EXTENSION}`];
const BROWSER_HARDENING = {
  BrowserSignin: 0,
  SyncDisabled: true,
  PasswordManagerEnabled: false,
  AutofillCreditCardEnabled: false,
  AutofillAddressEnabled: false,
  PaymentMethodQueryEnabled: false,
  IncognitoModeAvailability: 1,
  BrowserGuestModeEnabled: false,
  BrowserAddPersonEnabled: false,
  RemoteDebuggingAllowed: false,
  ExtensionInstallBlocklist: ['*'],
  ExtensionInstallAllowlist: [CLAUDE_EXTENSION],
};

// Chrome ranks an exact-host filter (".host") above a subdomain one, then longer host, then longer path, so a block only wins when written in the allow's own host form.
const chromeFilter = (entry: WebEntry, path = entry.path) => `${entry.subdomains || /^[\d.:]+$/.test(entry.host) ? '' : '.'}${entry.host}${path}`;

export function browserPolicy(access: ClientAccess) {
  const web = access.granted
    .filter((g) => g.account.kind === 'web')
    .sort((a, b) => a.slice.name.localeCompare(b.slice.name))
    .map((g) => ({ entries: (g.slice.paths ?? []).map(parseWebEntry).filter((entry) => entry !== null), blocked: g.slice.blockedPaths ?? [] }));
  const allowed = web.flatMap((site) => site.entries);
  const covers = (site: WebEntry, entry: WebEntry) => entry.host === site.host || (site.subdomains && entry.host.endsWith(`.${site.host}`));
  const blocked = web.flatMap((site) => allowed.filter((entry) => site.entries.some((own) => covers(own, entry))).flatMap((entry) => site.blocked.map((path) => chromeFilter(entry, path))));
  return {
    URLBlocklist: ['*', ...new Set(blocked)],
    URLAllowlist: [...new Set([...allowed.map((entry) => chromeFilter(entry)), ...BROWSER_PAGES])],
    ...BROWSER_HARDENING,
  };
}

export function canCheckout(granted: GrantedSlice): boolean {
  return granted.account.kind === 'secret';
}

export function toolName(sliceName: string, tool: string): string {
  return `${sliceName}__${tool}`;
}

// Slice names may themselves contain "__", so the longest granted prefix wins.
export function splitToolName(access: ClientAccess, name: string): { granted: GrantedSlice; tool: string } | null {
  let best: GrantedSlice | null = null;
  for (const g of access.granted) {
    if (name.startsWith(`${g.slice.name}__`) && (!best || g.slice.name.length > best.slice.name.length)) best = g;
  }
  return best ? { granted: best, tool: name.slice(best.slice.name.length + 2) } : null;
}
