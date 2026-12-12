import { createReadStream, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

export type Encoding = 'raw' | 'base64' | 'url';
export interface Hit { file: string; line: number; provider: string; encoding: Encoding; masked: string }
export interface ScanResult { files: number; lines: number; hits: Hit[] }

interface Pattern { provider: string; re: RegExp; group?: number }

// Order = priority: an earlier pattern wins when two matches overlap.
export const PATTERNS: Pattern[] = [
  { provider: 'Anthropic API key', re: /\bsk-ant-[a-z]+\d*-[A-Za-z0-9_-]{20,}/g },
  { provider: 'OpenAI API key', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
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
  { provider: 'Database URL with password', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^:\s/@'"]+:[^@\s/'"]+@[^\s/'"]+/g },
  { provider: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { provider: 'Bearer token', re: /\bBearer\s+([A-Za-z0-9._~+/-]{24,}=*)/g, group: 1 },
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

function decoded(text: string): Array<{ text: string; encoding: Encoding }> {
  const out: Array<{ text: string; encoding: Encoding }> = [];
  for (const run of text.match(/[A-Za-z0-9+/_-]{24,}={0,2}/g) ?? []) {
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

export function scanLine(text: string): Array<Omit<Hit, 'file' | 'line'>> {
  const seen = new Set<string>();
  const out: Array<Omit<Hit, 'file' | 'line'>> = [];
  const visit = (chunk: string, encoding: Encoding, depth: number) => {
    for (const { provider, secret } of matches(chunk)) {
      const id = `${provider}\0${secret}`;
      if (seen.has(id)) continue;
      seen.add(id);
      out.push({ provider, encoding, masked: mask(secret) });
    }
    if (depth < 2) for (const next of decoded(chunk)) visit(next.text, encoding === 'raw' ? next.encoding : encoding, depth + 1);
  };
  visit(text, 'raw', 0);
  return out;
}

function listFiles(root: string): string[] {
  if (!statSync(root).isDirectory()) return [root];
  const out: string[] = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const full = join(root, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full));
    else if (entry.isFile() && entry.name.endsWith('.jsonl')) out.push(full);
  }
  return out.sort();
}

export async function scanPaths(roots: string[]): Promise<ScanResult> {
  const result: ScanResult = { files: 0, lines: 0, hits: [] };
  for (const root of roots) {
    for (const file of listFiles(root)) {
      result.files++;
      let line = 0;
      for await (const text of createInterface({ input: createReadStream(file, 'utf8'), crlfDelay: Infinity })) {
        line++;
        for (const hit of scanLine(text)) result.hits.push({ file, line, ...hit });
      }
      result.lines += line;
    }
  }
  return result;
}

export function countByProvider(hits: Hit[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const hit of hits) counts.set(hit.provider, (counts.get(hit.provider) ?? 0) + 1);
  return new Map([...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

export function formatReport(result: ScanResult, opts: { summary?: boolean } = {}): string {
  const lines = [`latchkey scan · ${result.files} files · ${result.lines} lines · ${result.hits.length} hits · nothing leaves this machine`];
  if (!opts.summary) for (const h of result.hits) lines.push(`${h.file}:${h.line}  ${h.provider}  ${h.encoding}  ${h.masked}`);
  if (result.hits.length) {
    lines.push('', 'per provider:');
    for (const [provider, n] of countByProvider(result.hits)) lines.push(`  ${provider.padEnd(28)} ${n}`);
    lines.push('', 'Rotate every key listed (README, "Rotate a leaked key"), then move it behind latchkey.');
  }
  return `${lines.join('\n')}\n`;
}
