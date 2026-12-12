import { createHash } from 'node:crypto';
import { createReadStream, existsSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

export type Encoding = 'raw' | 'base64' | 'url';
export interface Hit { file: string; line: number; provider: string; encoding: Encoding; masked: string }
export interface ScanResult { files: number; lines: number; hits: Hit[]; distinct: number }

interface Pattern { provider: string; re: RegExp; group?: number }

// Order = priority: an earlier pattern wins when two matches overlap.
export const PATTERNS: Pattern[] = [
  { provider: 'Anthropic API key', re: /(?<![\w-])sk-ant-[a-z]+\d*-[A-Za-z0-9_-]{20,}/g },
  { provider: 'OpenAI API key', re: /(?<![\w-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
  { provider: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/g },
  { provider: 'AWS access key id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { provider: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}/g },
  { provider: 'Google OAuth token', re: /\b(?:ya29\.[0-9A-Za-z_-]{20,}|1\/\/0[0-9A-Za-z_-]{30,})/g },
  { provider: 'Google OAuth client secret', re: /\bGOCSPX-[A-Za-z0-9_-]{20,}/g },
  { provider: 'Slack webhook URL', re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g },
  { provider: 'Slack token', re: /\bxox[abprse]-[A-Za-z0-9-]{10,}/g },
  { provider: 'Stripe key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}/g },
  { provider: 'Notion token', re: /\b(?:ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43}\b)/g },
  { provider: 'Linear API key', re: /\blin_api_[A-Za-z0-9]{30,}/g },
  { provider: 'Supabase key', re: /\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,})/g },
  { provider: 'Shopify token', re: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g },
  { provider: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{34,}/g },
  { provider: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { provider: 'SendGrid key', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g },
  { provider: 'Telegram bot token', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}/g },
  { provider: 'latchkey client key', re: /\blk_[a-z0-9-]{1,40}_[A-Za-z0-9_-]{43}/g },
  { provider: 'Private key', re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[A-Za-z0-9+/=\s\\n]{20,}/g },
  { provider: 'Database URL with password', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^:\s/@'"]+:[^@\s'"]+@[^\s/'"]+/g },
  { provider: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { provider: 'Bearer token', re: /\bBearer\s+([A-Za-z0-9._~+/-]{24,}=*)/g, group: 1 },
  { provider: 'Key or password assignment', re: /\b[A-Z][A-Z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|ACCESS_KEY)[A-Z0-9_]*\s*[=:]\s*["']?([^\s"'\\$<{(][^\s"'\\]{11,})/g, group: 1 },
];

const PLACEHOLDER = /example|your[_-]?(?:api[_-]?)?(?:key|token|secret)|:(?:password|pass|secret|changeme)@|(.)\1{7,}|\*{3,}|\.\.\.|…/i;

export function mask(secret: string): string {
  if (secret.length >= 20) return `${secret.slice(0, 4)}…${secret.slice(-2)}`;
  if (secret.length >= 10) return `${secret.slice(0, 2)}…`;
  return '…';
}

function printable(buf: Buffer): boolean {
  if (buf.length < 16) return false;
  const head = buf.subarray(0, 512);
  let ok = 0;
  for (const byte of head) if ((byte >= 0x20 && byte < 0x7f) || byte === 9 || byte === 10 || byte === 13) ok++;
  return ok / head.length >= 0.95;
}

const B64_LINE = /^[A-Za-z0-9+/]{76}$/;
const B64_CHAR = /[A-Za-z0-9+/]/;

// `base64` wraps at 76 columns; join the wrapped lines (real or JSON-escaped newlines) back into one blob.
function wrappedBlobs(text: string): string[] {
  if (!text.includes('\n') && !text.includes('\\n')) return [];
  const out: string[] = [];
  let blob = '';
  for (const part of text.split(/\\r|\\n|\r|\n/)) {
    if (!part) continue;
    if (blob) {
      if (B64_LINE.test(part)) {
        blob += part;
        continue;
      }
      blob += /^[A-Za-z0-9+/]*={0,2}/.exec(part)?.[0] ?? '';
      out.push(blob);
      blob = '';
    }
    if (part.length >= 76 && B64_LINE.test(part.slice(-76))) {
      let i = part.length - 76;
      while (i > 0 && B64_CHAR.test(part[i - 1]!)) i--;
      blob = part.slice(i);
    }
  }
  if (blob) out.push(blob);
  return out.filter((b) => b.length > 76);
}

function base64Runs(text: string): string[] {
  return [...(text.match(/[A-Za-z0-9+/_-]{24,}={0,2}/g) ?? []), ...wrappedBlobs(text)];
}

function decoded(text: string): Array<{ text: string; encoding: Encoding }> {
  const out: Array<{ text: string; encoding: Encoding }> = [];
  for (const run of base64Runs(text)) {
    const buf = Buffer.from(run, 'base64');
    if (printable(buf)) out.push({ text: buf.toString('latin1'), encoding: 'base64' });
  }
  if (!/%[0-9A-Fa-f]{2}/.test(text)) return out;
  for (const run of text.split(/[\s"'<>]+/)) {
    if (!/%[0-9A-Fa-f]{2}/.test(run)) continue;
    try {
      const plain = decodeURIComponent(run);
      if (plain !== run) out.push({ text: plain, encoding: 'url' });
    } catch {}
  }
  return out;
}

function matches(text: string): Array<{ provider: string; secret: string }> {
  const taken: Array<[number, number]> = [];
  const found: Array<{ provider: string; secret: string }> = [];
  for (const { provider, re, group } of PATTERNS) {
    for (const m of text.matchAll(re)) {
      const start = m.index;
      const end = start + m[0].length;
      if (taken.some(([a, b]) => start < b && end > a)) continue;
      taken.push([start, end]);
      const secret = group ? m[group] : m[0];
      if (secret && !PLACEHOLDER.test(secret)) found.push({ provider, secret });
    }
  }
  return found;
}

type LineHit = Omit<Hit, 'file' | 'line'>;

function scanLineKeyed(text: string): Array<{ hit: LineHit; key: string }> {
  const seen = new Set<string>();
  const out: Array<{ hit: LineHit; key: string }> = [];
  const visit = (chunk: string, encoding: Encoding, depth: number) => {
    for (const { provider, secret } of matches(chunk)) {
      const key = createHash('sha256').update(`${provider}\0${secret}`).digest('hex');
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ hit: { provider, encoding, masked: mask(secret) }, key });
    }
    if (depth < 2) for (const next of decoded(chunk)) visit(next.text, encoding === 'raw' ? next.encoding : encoding, depth + 1);
  };
  visit(text, 'raw', 0);
  return out;
}

export function scanLine(text: string): LineHit[] {
  return scanLineKeyed(text).map(({ hit }) => hit);
}

function listFiles(root: string): string[] {
  if (!statSync(root).isDirectory()) return [root];
  const out: string[] = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const full = join(root, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full));
    else if (entry.name.endsWith('.jsonl') && (entry.isFile() || (entry.isSymbolicLink() && existsSync(full) && statSync(full).isFile()))) out.push(full);
  }
  return out.sort();
}

export async function scanPaths(roots: string[]): Promise<ScanResult> {
  const missing = roots.filter((root) => !existsSync(root));
  if (missing.length) throw new Error(`not found: ${missing.join(', ')}`);
  const result: ScanResult = { files: 0, lines: 0, hits: [], distinct: 0 };
  const keys = new Set<string>();
  for (const root of roots) {
    for (const file of listFiles(root)) {
      result.files++;
      let line = 0;
      for await (const text of createInterface({ input: createReadStream(file, 'utf8'), crlfDelay: Infinity })) {
        line++;
        for (const { hit, key } of scanLineKeyed(text)) {
          keys.add(key);
          result.hits.push({ file, line, ...hit });
        }
      }
      result.lines += line;
    }
  }
  result.distinct = keys.size;
  return result;
}

export function countByProvider(hits: Hit[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const hit of hits) counts.set(hit.provider, (counts.get(hit.provider) ?? 0) + 1);
  return new Map([...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

export function formatReport(result: ScanResult, opts: { summary?: boolean } = {}): string {
  const lines = [`latchkey scan · ${result.files} files · ${result.lines} lines · ${result.hits.length} hits (${result.distinct} distinct) · nothing leaves this machine`];
  if (!opts.summary) for (const h of result.hits) lines.push(`${h.file}:${h.line}  ${h.provider}  ${h.encoding}  ${h.masked}`);
  if (result.hits.length) {
    lines.push('', 'per provider (hits):');
    for (const [provider, n] of countByProvider(result.hits)) lines.push(`  ${provider.padEnd(28)} ${n}`);
    lines.push('', 'Rotate every key listed (README, "Rotate a leaked key"), then move it behind latchkey.');
  }
  return `${lines.join('\n')}\n`;
}
