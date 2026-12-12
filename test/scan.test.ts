import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, expect, test } from 'vitest';
import { formatReport, mask, scanLine, scanPaths } from '../src/scan.js';

const body = (n: number, chars = 'aB3xY7kQ9z') => Array.from({ length: n }, (_, i) => chars[(i * 7) % chars.length]).join('');
const fake = {
  anthropic: ['sk', 'ant', 'api03', body(40)].join('-'),
  openai: ['sk', 'proj', body(40)].join('-'),
  github: ['ghp', body(36)].join('_'),
  aws: ['AK', 'IA', 'Q7ZXK2M4N8P3R5T6'].join(''),
  db: ['postgres', '://app:', body(16), '@db.sample.test:5432'].join(''),
  slackHook: ['https://hooks.slack.com/services/', 'T0SAMPLE1/', 'B0SAMPLE2/', body(24)].join(''),
};

const dir = mkdtempSync(join(tmpdir(), 'latchkey-scan-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test('mask shows at most the first 4 and last 2 characters', () => {
  const masked = mask(fake.anthropic);
  expect(masked).toBe(`${fake.anthropic.slice(0, 4)}…${fake.anthropic.slice(-2)}`);
  expect(mask('short-secret')).toBe('sh…');
  expect(mask('tiny')).toBe('…');
});

test('finds raw keys per provider and never returns the secret', () => {
  const line = JSON.stringify({ message: { content: `export A=${fake.anthropic} B=${fake.github} C=${fake.aws} D=${fake.slackHook}` } });
  const hits = scanLine(line);
  expect(hits.map((h) => h.provider).sort()).toEqual(['AWS access key id', 'Anthropic API key', 'GitHub token', 'Slack webhook URL']);
  expect(hits.every((h) => h.encoding === 'raw')).toBe(true);
  const json = JSON.stringify(hits);
  for (const secret of [fake.anthropic, fake.github, fake.aws, fake.slackHook]) expect(json).not.toContain(secret.slice(4, -2));
});

test('an Anthropic key is not reported twice as an OpenAI key', () => {
  expect(scanLine(fake.anthropic).map((h) => h.provider)).toEqual(['Anthropic API key']);
  expect(scanLine(fake.openai).map((h) => h.provider)).toEqual(['OpenAI API key']);
});

test('decodes base64 and URL-encoded blobs', () => {
  const b64 = Buffer.from(`{"token":"${fake.github}"}`).toString('base64');
  expect(scanLine(`{"data":"${b64}"}`)).toEqual([{ provider: 'GitHub token', encoding: 'base64', masked: mask(fake.github) }]);
  const url = `https://example.test/cb?conn=${encodeURIComponent(fake.db)}`;
  expect(scanLine(url)).toEqual([{ provider: 'Database URL with password', encoding: 'url', masked: mask(fake.db) }]);
});

test('ignores ordinary text, ids and binary base64', () => {
  const png = Buffer.from(Array.from({ length: 300 }, (_, i) => (i * 37) % 256)).toString('base64');
  const line = JSON.stringify({ text: 'run npm test, sha 3f9c2a1b7d4e6f8091a2b3c4d5e6f708192a3b4c, see /v1/users/42', image: png, ask: 'set sk-your-key-here' });
  expect(scanLine(line)).toEqual([]);
});

test('skips documented example and placeholder values', () => {
  const awsDocs = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
  const padded = ['ghp', 'x'.repeat(36)].join('_');
  expect(scanLine(`${awsDocs} ${padded} postgres://user:password@localhost:5432`)).toEqual([]);
  expect(scanLine(fake.db).map((h) => h.provider)).toEqual(['Database URL with password']);
});

test('scans .jsonl files under a folder with line numbers and skips other files', async () => {
  mkdirSync(join(dir, 'proj-a'), { recursive: true });
  writeFileSync(join(dir, 'proj-a', 's1.jsonl'), ['{"a":"hello"}', JSON.stringify({ out: fake.aws }), '{"b":"bye"}'].join('\n'));
  writeFileSync(join(dir, 'proj-a', 'notes.txt'), fake.github);
  const result = await scanPaths([dir]);
  expect(result.files).toBe(1);
  expect(result.lines).toBe(3);
  expect(result.hits).toEqual([{ file: join(dir, 'proj-a', 's1.jsonl'), line: 2, provider: 'AWS access key id', encoding: 'raw', masked: mask(fake.aws) }]);
});

test('report lists masked hits, and --summary prints only counts per provider', async () => {
  const file = join(dir, 'one.jsonl');
  writeFileSync(file, `${JSON.stringify({ x: fake.github })}\n${JSON.stringify({ y: fake.anthropic })}\n`);
  const result = await scanPaths([file]);
  const full = formatReport(result);
  expect(full).toContain(`${file}:1  GitHub token  raw  ${mask(fake.github)}`);
  expect(full).not.toContain(fake.github);
  expect(full).not.toContain(fake.anthropic);
  const summary = formatReport(result, { summary: true });
  expect(summary).not.toContain(file);
  expect(summary).not.toContain('…');
  expect(summary).toMatch(/GitHub token\s+1/);
  expect(formatReport({ files: 0, lines: 0, hits: [], distinct: 0 })).toBe('latchkey scan · 0 files · 0 lines · 0 hits (0 distinct) · nothing leaves this machine\n');
});

test('finds base64 wrapped at 76 columns, with real or JSON-escaped newlines', () => {
  const env = `SUPABASE_URL=https://db.sample.test\nNOTE=${body(60)}\nGITHUB=${fake.github}\n`;
  const wrapped = Buffer.from(env).toString('base64').match(/.{1,76}/g)!;
  expect(scanLine(JSON.stringify({ out: wrapped.join('\n') })).map((h) => [h.provider, h.encoding])).toEqual([['GitHub token', 'base64']]);
  expect(scanLine(wrapped.join('\n')).map((h) => h.provider)).toContain('GitHub token');
});

test('finds keys without a known prefix when assigned to a key-like name, skipping references', () => {
  const value = body(32, '0123456789abcdef');
  expect(scanLine(`ZYTE_API_KEY=${value}`)).toEqual([{ provider: 'Key or password assignment', encoding: 'raw', masked: mask(value) }]);
  expect(scanLine(`DB_PASSWORD: "${body(14)}"`).map((h) => h.provider)).toEqual(['Key or password assignment']);
  expect(scanLine('API_TOKEN=$API_TOKEN SECRET=${SECRET} SESSION_SECRET: required(\'SESSION_SECRET\') X_TOKEN=<token>')).toEqual([]);
});

test('word boundaries and passwords with a slash', () => {
  expect(scanLine(`class="foo-sk-${body(24)}"`)).toEqual([]);
  const slashed = ['postgres://app:', body(8), '/', body(8), '@db.sample.test:5432'].join('');
  expect(scanLine(slashed)).toEqual([{ provider: 'Database URL with password', encoding: 'raw', masked: mask(slashed) }]);
});

test('counts distinct keys, follows symlinked files and refuses a missing path', async () => {
  const sub = join(dir, 'distinct');
  mkdirSync(sub, { recursive: true });
  writeFileSync(join(sub, 'a.jsonl'), [fake.github, fake.github, fake.aws].map((s) => JSON.stringify({ s })).join('\n'));
  symlinkSync(join(sub, 'a.jsonl'), join(sub, 'link.jsonl'));
  const result = await scanPaths([sub]);
  expect([result.files, result.hits.length, result.distinct]).toEqual([2, 6, 2]);
  await expect(scanPaths([join(dir, 'nope')])).rejects.toThrow('not found');
});
