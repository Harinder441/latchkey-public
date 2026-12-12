import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Hono } from 'hono';
import { beforeAll, beforeEach, expect, test } from 'vitest';
import { encryptCredential } from '../../src/crypto.js';
import * as store from '../../src/db.js';
import type { Db } from '../../src/db.js';
import { GDRIVE_READ_TOOLS, GDRIVE_SCOPES } from '../../src/oauth/google.js';
import type { CallToolResult } from '../../src/types.js';
import { type FetchHandler, fakeFetch, seedClient, seedSlice, testApp, testDb, testEnv } from '../helpers.js';

let db: Db;
let reset: () => Promise<void>;

beforeAll(async () => ({ db, reset } = await testDb()));
beforeEach(() => reset());

async function connectTo(app: Hono, key: string): Promise<Client> {
  const transport = new StreamableHTTPClientTransport(new URL('https://latchkey.test/mcp'), {
    fetch: async (url, init) => app.request(String(url), init),
    requestInit: { headers: { Authorization: `Bearer ${key}` } },
  });
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(transport);
  return client;
}

const text = (result: unknown) => (result as CallToolResult).content.map((c) => (c.type === 'text' ? c.text : '')).join('');
const DOC_ID = 'doc1234567890';
const DRIVE = 'https://www.googleapis.com/drive/v3';
const DOCS = 'https://docs.googleapis.com/v1';

async function setup(handler: FetchHandler) {
  const key = await seedClient(db, 'mac');
  const account = { name: 'gdrive-me', kind: 'gdrive' as const, label: 'me@x.com' };
  const read = await seedSlice(db, account, { name: 'gdrive_me_read', tools: GDRIVE_READ_TOOLS, credential: { type: 'oauth', accessToken: 'read-token' } });
  const write = await store.createSlice(db, { accountId: read.accountId, name: 'gdrive_me_write', scope: '', tools: null, methods: null, paths: null });
  await store.updateSlice(db, write.id, { credentialEnc: encryptCredential({ type: 'oauth', accessToken: 'write-token' }, testEnv.masterKey), status: 'ok' });
  await store.setGrant(db, 'mac', read.id, true);
  await store.setGrant(db, 'mac', write.id, true);
  const fetchFn = fakeFetch(handler);
  const client = await connectTo(testApp(db, fetchFn).app, key);
  const call = async (name: string, args: Record<string, unknown>) => (await client.callTool({ name, arguments: args })) as CallToolResult;
  return { client, fetchFn, call };
}

const meta = (mimeType: string, extra: Record<string, unknown> = {}) =>
  Response.json({ id: DOC_ID, name: 'File', mimeType, modifiedTime: '2026-11-01T00:00:00Z', webViewLink: `https://drive.google.com/${DOC_ID}`, ...extra });

test('tools/list: the read access shows the five read tools; the write access all ten; label prefix', async () => {
  const { client } = await setup(() => new Response('unexpected', { status: 599 }));
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name);
  expect(names.filter((n) => n.startsWith('gdrive_me_read__')).map((n) => n.split('__')[1])).toEqual(['search', 'list_folder', 'read', 'list_sheets', 'read_sheet']);
  expect(names.filter((n) => n.startsWith('gdrive_me_write__')).map((n) => n.split('__')[1])).toEqual([
    'search',
    'list_folder',
    'read',
    'list_sheets',
    'read_sheet',
    'create_doc',
    'append_to_doc',
    'replace_in_doc',
    'update_sheet',
    'create_sheet',
  ]);
  expect(tools.every((t) => t.description?.startsWith('me@x.com: '))).toBe(true);
});

test('search builds an escaped Drive query across all drives with the slice token', async () => {
  const { fetchFn, call } = await setup(() =>
    Response.json({ files: [{ id: DOC_ID, name: 'N', mimeType: 'application/vnd.google-apps.document', modifiedTime: 'T', webViewLink: 'L' }], incompleteSearch: false }),
  );
  const found = JSON.parse(text(await call('gdrive_me_read__search', { text: "it's", type: 'doc', max: 500 })));
  const url = new URL(fetchFn.calls[0]!.url);
  expect(url.origin + url.pathname).toBe(`${DRIVE}/files`);
  expect(url.searchParams.get('q')).toBe("trashed = false and fullText contains 'it\\'s' and mimeType = 'application/vnd.google-apps.document'");
  expect(url.searchParams.get('pageSize')).toBe('50');
  expect(url.searchParams.get('corpora')).toBe('allDrives');
  expect(url.searchParams.get('includeItemsFromAllDrives')).toBe('true');
  expect(found).toEqual({ files: [{ id: DOC_ID, name: 'N', type: 'doc', mimeType: 'application/vnd.google-apps.document', modifiedTime: 'T', url: 'L' }], incompleteSearch: false });
  expect(fetchFn.calls.every((c) => (c.init.headers as Record<string, string>).Authorization === 'Bearer read-token')).toBe(true);
});

test('list_folder lists a folder, defaulting to root, and passes the page token', async () => {
  const { fetchFn, call } = await setup(() => Response.json({ files: [], nextPageToken: 'next' }));
  expect(JSON.parse(text(await call('gdrive_me_read__list_folder', {})))).toEqual({ files: [], nextPageToken: 'next' });
  await call('gdrive_me_read__list_folder', { folderId: 'folder123456', pageToken: 'p2' });
  const [first, second] = fetchFn.calls.map((c) => new URL(c.url).searchParams);
  expect(first?.get('q')).toBe("'root' in parents and trashed = false");
  expect(second?.get('q')).toBe("'folder123456' in parents and trashed = false");
  expect(second?.get('pageToken')).toBe('p2');
  expect((await call('gdrive_me_read__list_folder', { folderId: "x' or 'a" })).isError).toBe(true);
  expect(fetchFn.calls).toHaveLength(2);
});

test('read exports Docs as markdown, Sheets as csv, text files raw; PDFs and folders get no content', async () => {
  let mimeType = '';
  const { fetchFn, call } = await setup((url) => {
    if (url.includes('/export?') || url.includes('alt=media')) return new Response('body text');
    return meta(mimeType);
  });
  const readAs = async (type: string) => {
    mimeType = type;
    fetchFn.calls.length = 0;
    return call('gdrive_me_read__read', { id: DOC_ID });
  };

  const doc = JSON.parse(text(await readAs('application/vnd.google-apps.document')));
  expect(doc).toMatchObject({ id: DOC_ID, type: 'doc', content: 'body text', offset: 0 });
  expect(doc.nextOffset).toBeUndefined();
  expect(fetchFn.calls.map((c) => c.url)).toEqual([
    `${DRIVE}/files/${DOC_ID}?fields=id%2Cname%2CmimeType%2CmodifiedTime%2Csize%2CwebViewLink&supportsAllDrives=true`,
    `${DRIVE}/files/${DOC_ID}/export?mimeType=text%2Fmarkdown`,
  ]);

  await readAs('application/vnd.google-apps.spreadsheet');
  expect(fetchFn.calls[1]?.url).toBe(`${DRIVE}/files/${DOC_ID}/export?mimeType=text%2Fcsv`);

  await readAs('text/plain');
  expect(fetchFn.calls[1]?.url).toBe(`${DRIVE}/files/${DOC_ID}?alt=media&supportsAllDrives=true`);

  const pdf = JSON.parse(text(await readAs('application/pdf')));
  expect(fetchFn.calls).toHaveLength(1);
  expect(pdf).toMatchObject({ type: 'pdf', content: null, url: `https://drive.google.com/${DOC_ID}` });
  expect(pdf.note).toMatch(/link/);

  const folder = await readAs('application/vnd.google-apps.folder');
  expect(folder.isError).toBe(true);
  expect(text(folder)).toMatch(/list_folder/);
});

test('read pages long files with offset', async () => {
  const long = 'x'.repeat(45_000);
  const { call } = await setup((url) => (url.includes('/export?') ? new Response(long) : meta('application/vnd.google-apps.document')));
  const first = JSON.parse(text(await call('gdrive_me_read__read', { id: DOC_ID })));
  expect(first.content.length).toBe(20_000);
  expect(first.nextOffset).toBe(20_000);
  const last = JSON.parse(text(await call('gdrive_me_read__read', { id: DOC_ID, offset: 40_000 })));
  expect(last.content.length).toBe(5_000);
  expect(last.offset).toBe(40_000);
  expect(last.nextOffset).toBeUndefined();
});

test('create_doc creates a Doc then inserts the text at the end', async () => {
  const { fetchFn, call } = await setup((url) => (url.endsWith('/documents') ? Response.json({ documentId: DOC_ID }) : Response.json({ replies: [{}] })));
  const created = JSON.parse(text(await call('gdrive_me_write__create_doc', { title: 'T', text: 'hello' })));
  expect(created).toEqual({ id: DOC_ID, url: `https://docs.google.com/document/d/${DOC_ID}/edit` });
  expect(fetchFn.calls.map((c) => [c.url, c.init.method, JSON.parse(String(c.init.body))])).toEqual([
    [`${DOCS}/documents`, 'POST', { title: 'T' }],
    [`${DOCS}/documents/${DOC_ID}:batchUpdate`, 'POST', { requests: [{ insertText: { endOfSegmentLocation: {}, text: 'hello' } }] }],
  ]);
  expect(fetchFn.calls.every((c) => (c.init.headers as Record<string, string>).Authorization === 'Bearer write-token')).toBe(true);
});

test('append_to_doc adds a new line of text; replace_in_doc replaces all and counts', async () => {
  const { fetchFn, call } = await setup((_url, init) =>
    JSON.parse(String(init.body)).requests[0].replaceAllText ? Response.json({ replies: [{ replaceAllText: { occurrencesChanged: 3 } }] }) : Response.json({ replies: [{}] }),
  );
  const bodies = () => fetchFn.calls.map((c) => JSON.parse(String(c.init.body)).requests[0]);

  expect(JSON.parse(text(await call('gdrive_me_write__append_to_doc', { id: DOC_ID, text: 'more' })))).toEqual({ id: DOC_ID, appended: 4 });
  expect(JSON.parse(text(await call('gdrive_me_write__replace_in_doc', { id: DOC_ID, find: 'a', replace: 'b' })))).toEqual({ id: DOC_ID, replaced: 3 });
  expect(bodies()).toEqual([
    { insertText: { endOfSegmentLocation: {}, text: '\nmore' } },
    { replaceAllText: { containsText: { text: 'a', matchCase: true }, replaceText: 'b' } },
  ]);
  expect((await call('gdrive_me_write__replace_in_doc', { id: DOC_ID, find: '', replace: 'b' })).isError).toBe(true);
  expect((await call('gdrive_me_write__append_to_doc', { id: DOC_ID, text: 'x'.repeat(50_001) })).isError).toBe(true);
  expect(fetchFn.calls).toHaveLength(2);
});

test('the read access cannot call create_doc', async () => {
  const { fetchFn, call } = await setup(() => new Response('unexpected', { status: 599 }));
  expect((await call('gdrive_me_read__create_doc', { title: 'T' })).isError).toBe(true);
  expect(fetchFn.calls).toEqual([]);
  expect((await store.listAudit(db)).map((a) => [a.action, a.ok])).toEqual([['gdrive_me_read__create_doc', false]]);
});

const SHEET = 'https://www.googleapis.com/auth/spreadsheets';
const SHEETS = 'https://sheets.googleapis.com/v4/spreadsheets';
const BOOK = { properties: { title: 'Budget' }, sheets: [{ properties: { title: 'Jan', gridProperties: { rowCount: 1000, columnCount: 26 } } }, { properties: { title: "Bob's", gridProperties: { rowCount: 5, columnCount: 3 } } }] };

test('list_sheets lists only spreadsheets, newest first, with a name filter', async () => {
  const { fetchFn, call } = await setup(() => Response.json({ files: [{ id: DOC_ID, name: 'Budget', mimeType: 'application/vnd.google-apps.spreadsheet', modifiedTime: 'T', webViewLink: 'L' }] }));
  expect(JSON.parse(text(await call('gdrive_me_read__list_sheets', { name: "it's", max: 5 })))).toEqual({ files: [{ id: DOC_ID, name: 'Budget', modifiedTime: 'T', url: 'L' }] });
  const url = new URL(fetchFn.calls[0]!.url);
  expect(url.origin + url.pathname).toBe(`${DRIVE}/files`);
  expect(url.searchParams.get('q')).toBe("trashed = false and mimeType = 'application/vnd.google-apps.spreadsheet' and name contains 'it\\'s'");
  expect(url.searchParams.get('orderBy')).toBe('modifiedTime desc');
  expect(url.searchParams.get('pageSize')).toBe('5');
  expect(url.searchParams.get('corpora')).toBe('allDrives');
  expect((fetchFn.calls[0]!.init.headers as Record<string, string>).Authorization).toBe('Bearer read-token');
});

test('read_sheet reads every tab with the tab list, or one A1 range', async () => {
  const { fetchFn, call } = await setup((url) => {
    if (url.includes('/values:batchGet')) {
      const ranges = new URL(url).searchParams.getAll('ranges');
      return Response.json({ valueRanges: ranges.map((range, i) => ({ range: `${range}!A1:B2`, values: i ? [] : [['a', 'b'], ['1', '2']] })) });
    }
    return Response.json(BOOK);
  });
  const all = JSON.parse(text(await call('gdrive_me_read__read_sheet', { id: DOC_ID })));
  expect(all).toEqual({
    id: DOC_ID,
    title: 'Budget',
    url: `https://docs.google.com/spreadsheets/d/${DOC_ID}/edit`,
    tabs: [{ title: 'Jan', rows: 1000, columns: 26 }, { title: "Bob's", rows: 5, columns: 3 }],
    ranges: [{ range: "'Jan'!A1:B2", values: [['a', 'b'], ['1', '2']] }, { range: "'Bob''s'!A1:B2", values: [] }],
    offset: 0,
  });
  const [meta1, values1] = fetchFn.calls.map((c) => new URL(c.url));
  expect(meta1!.origin + meta1!.pathname).toBe(`${SHEETS}/${DOC_ID}`);
  expect(meta1!.searchParams.get('fields')).toBe('properties.title,sheets.properties(title,gridProperties(rowCount,columnCount))');
  expect(values1!.searchParams.getAll('ranges')).toEqual(["'Jan'", "'Bob''s'"]);

  fetchFn.calls.length = 0;
  const one = JSON.parse(text(await call('gdrive_me_read__read_sheet', { id: DOC_ID, range: 'Jan!A1:B2' })));
  expect(one.ranges).toEqual([{ range: 'Jan!A1:B2!A1:B2', values: [['a', 'b'], ['1', '2']] }]);
  expect(new URL(fetchFn.calls[1]!.url).searchParams.getAll('ranges')).toEqual(['Jan!A1:B2']);
  expect((await call('gdrive_me_read__read_sheet', { id: DOC_ID, range: '' })).isError).toBe(true);
});

test('read_sheet pages long sheets by row with offset', async () => {
  const rows = Array.from({ length: 3000 }, (_, i) => [`row ${i}`, 'x'.repeat(10)]);
  const { call } = await setup((url) => (url.includes('/values:batchGet') ? Response.json({ valueRanges: [{ range: 'Jan!A1:B3000', values: rows }] }) : Response.json(BOOK)));
  const first = JSON.parse(text(await call('gdrive_me_read__read_sheet', { id: DOC_ID, range: 'Jan' })));
  const kept = first.ranges[0].values.length;
  expect(kept).toBeGreaterThan(100);
  expect(kept).toBeLessThan(3000);
  expect(JSON.stringify(first.ranges).length).toBeLessThan(21_000);
  expect(first.nextOffset).toBe(kept);
  const last = JSON.parse(text(await call('gdrive_me_read__read_sheet', { id: DOC_ID, range: 'Jan', offset: 2990 })));
  expect(last.ranges[0].values).toEqual(rows.slice(2990));
  expect(last.nextOffset).toBeUndefined();
});

test('update_sheet overwrites a range or appends rows, USER_ENTERED, with the write token', async () => {
  const { fetchFn, call } = await setup((url) =>
    url.includes(':append') ? Response.json({ updates: { updatedRange: 'Jan!A5:B5', updatedRows: 1, updatedCells: 2 } }) : Response.json({ updatedRange: 'Jan!A1:B2', updatedRows: 2, updatedCells: 4 }),
  );
  const rows = [['a', 1], ['=SUM(B1)', null]];
  expect(JSON.parse(text(await call('gdrive_me_write__update_sheet', { id: DOC_ID, range: 'Jan!A1', rows })))).toEqual({ id: DOC_ID, mode: 'overwrite', updatedRange: 'Jan!A1:B2', updatedRows: 2, updatedCells: 4 });
  expect(JSON.parse(text(await call('gdrive_me_write__update_sheet', { id: DOC_ID, range: 'Jan', rows: [['c', 3]], mode: 'append' })))).toEqual({ id: DOC_ID, mode: 'append', updatedRange: 'Jan!A5:B5', updatedRows: 1, updatedCells: 2 });
  expect(fetchFn.calls.map((c) => [c.url, c.init.method, JSON.parse(String(c.init.body))])).toEqual([
    [`${SHEETS}/${DOC_ID}/values/Jan!A1?valueInputOption=USER_ENTERED`, 'PUT', { range: 'Jan!A1', majorDimension: 'ROWS', values: rows }],
    [`${SHEETS}/${DOC_ID}/values/Jan:append?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS`, 'POST', { majorDimension: 'ROWS', values: [['c', 3]] }],
  ]);
  expect(fetchFn.calls.every((c) => (c.init.headers as Record<string, string>).Authorization === 'Bearer write-token')).toBe(true);

  expect((await call('gdrive_me_write__update_sheet', { id: DOC_ID, range: 'Jan', rows: ['flat'] })).isError).toBe(true);
  expect((await call('gdrive_me_write__update_sheet', { id: DOC_ID, range: 'Jan', rows: [[{ a: 1 }]] })).isError).toBe(true);
  expect((await call('gdrive_me_write__update_sheet', { id: DOC_ID, range: 'Jan', rows: [['x'.repeat(50_001)]] })).isError).toBe(true);
  expect((await call('gdrive_me_write__update_sheet', { id: DOC_ID, range: 'Jan', rows: [['a']], mode: 'clear' })).isError).toBe(true);
  expect(fetchFn.calls).toHaveLength(2);
});

test('create_sheet creates a spreadsheet with tabs, then writes the first rows into the first tab', async () => {
  const { fetchFn, call } = await setup((url) =>
    url === SHEETS ? Response.json({ spreadsheetId: DOC_ID, spreadsheetUrl: 'https://docs.google.com/x', sheets: [{ properties: { title: 'Data' } }, { properties: { title: 'Notes' } }] }) : Response.json({ updatedRows: 1 }),
  );
  const created = JSON.parse(text(await call('gdrive_me_write__create_sheet', { title: 'T', tabs: ['Data', 'Notes'], rows: [['h1', 'h2']] })));
  expect(created).toEqual({ id: DOC_ID, url: 'https://docs.google.com/x', tabs: ['Data', 'Notes'] });
  expect(fetchFn.calls.map((c) => [c.url, c.init.method, JSON.parse(String(c.init.body))])).toEqual([
    [SHEETS, 'POST', { properties: { title: 'T' }, sheets: [{ properties: { title: 'Data' } }, { properties: { title: 'Notes' } }] }],
    [`${SHEETS}/${DOC_ID}/values/'Data'!A1?valueInputOption=USER_ENTERED`, 'PUT', { range: "'Data'!A1", majorDimension: 'ROWS', values: [['h1', 'h2']] }],
  ]);
  fetchFn.calls.length = 0;
  await call('gdrive_me_write__create_sheet', { title: 'Bare' });
  expect(fetchFn.calls.map((c) => JSON.parse(String(c.init.body)))).toEqual([{ properties: { title: 'Bare' } }]);
});

test('the read access cannot call update_sheet or create_sheet', async () => {
  const { fetchFn, call } = await setup(() => new Response('unexpected', { status: 599 }));
  expect((await call('gdrive_me_read__update_sheet', { id: DOC_ID, range: 'A1', rows: [['a']] })).isError).toBe(true);
  expect((await call('gdrive_me_read__create_sheet', { title: 'T' })).isError).toBe(true);
  expect(fetchFn.calls).toEqual([]);
});

test('the write scope adds spreadsheets; the read scope stays drive.readonly', () => {
  expect(GDRIVE_SCOPES.write.split(' ')).toContain(SHEET);
  expect(GDRIVE_SCOPES.read).toBe('https://www.googleapis.com/auth/drive.readonly');
});

test('a Google error becomes isError and the audit keeps only our error text', async () => {
  const { call } = await setup((url) => (url.includes('/export?') ? new Response('File not found', { status: 404 }) : meta('application/vnd.google-apps.document')));
  const result = await call('gdrive_me_read__read', { id: DOC_ID });
  expect(result.isError).toBe(true);
  expect(text(result)).toMatch(/^gdrive 404/);
  const [row] = await store.listAudit(db);
  expect(row).toMatchObject({ ok: false, detail: 'gdrive 404: File not found' });
});
