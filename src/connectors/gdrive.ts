import type { CallToolResult, Connector, SliceCtx, Tool } from '../types.js';

const DRIVE = 'https://www.googleapis.com/drive/v3';
const DOCS = 'https://docs.googleapis.com/v1';
const SHEETS = 'https://sheets.googleapis.com/v4/spreadsheets';
const MAX_LIST = 50;
const MAX_TEXT_CHARS = 20_000;
const MAX_RAW_BYTES = 1_000_000;
const MAX_WRITE_CHARS = 50_000;

const FILE_FIELDS = 'id,name,mimeType,modifiedTime,size,webViewLink';
const ALL_DRIVES = { corpora: 'allDrives', includeItemsFromAllDrives: 'true', supportsAllDrives: 'true' };
const TYPES: Record<string, string> = {
  doc: 'application/vnd.google-apps.document',
  sheet: 'application/vnd.google-apps.spreadsheet',
  slides: 'application/vnd.google-apps.presentation',
  pdf: 'application/pdf',
  folder: 'application/vnd.google-apps.folder',
  drawing: 'application/vnd.google-apps.drawing',
};
const EXPORTS: Record<string, string> = { [TYPES.doc!]: 'text/markdown', [TYPES.sheet!]: 'text/csv', [TYPES.slides!]: 'text/plain' };
const RAW_TEXT = ['application/json', 'application/xml', 'application/x-yaml'];

const readOnly = { readOnlyHint: true };
const docId = { type: 'string', description: 'Google Doc id (from search or the URL)' };
const sheetId = { type: 'string', description: 'spreadsheet id (from list_sheets or the URL)' };

export const GDRIVE_TOOLS: Tool[] = [
  {
    name: 'search',
    description: 'Search Drive (incl. shared drives). Fields are ANDed; newest first. Returns id, name, type, modifiedTime and link per file.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'full-text match on name and content' },
        name: { type: 'string', description: 'name contains' },
        folderId: { type: 'string', description: 'only files directly in this folder' },
        type: { type: 'string', enum: ['doc', 'sheet', 'slides', 'pdf', 'folder'] },
        modifiedAfter: { type: 'string', description: 'RFC 3339 time, e.g. 2026-11-01T00:00:00Z' },
        q: { type: 'string', description: 'raw Drive query, ANDed on' },
        max: { type: 'number', maximum: MAX_LIST },
      },
    },
    annotations: readOnly,
  },
  {
    name: 'list_folder',
    description: 'List a folder (default: My Drive root), folders first.',
    inputSchema: { type: 'object', properties: { folderId: { type: 'string' }, max: { type: 'number', maximum: MAX_LIST }, pageToken: { type: 'string' } } },
    annotations: readOnly,
  },
  {
    name: 'read',
    description: `Read a file as text: Docs as markdown, Sheets as CSV (first sheet only; read_sheet reads every tab), Slides and text files as plain text. At most ${MAX_TEXT_CHARS} characters from offset; nextOffset is set when more remains. Other files return only metadata and a link.`,
    inputSchema: { type: 'object', properties: { id: { type: 'string' }, offset: { type: 'number', minimum: 0 } }, required: ['id'] },
    annotations: readOnly,
  },
  {
    name: 'list_sheets',
    description: 'List Google Sheets (incl. shared drives), newest first. Returns id, name, modifiedTime and link per spreadsheet.',
    inputSchema: { type: 'object', properties: { name: { type: 'string', description: 'name contains' }, max: { type: 'number', maximum: MAX_LIST } } },
    annotations: readOnly,
  },
  {
    name: 'read_sheet',
    description: `Read a Google Sheet: its tab list plus the cell values of every tab, or only of range. Rows from offset (counted across all returned ranges) up to about ${MAX_TEXT_CHARS} characters; nextOffset is set when more remains.`,
    inputSchema: {
      type: 'object',
      properties: { id: sheetId, range: { type: 'string', description: 'A1 range, e.g. "Jan!A1:D50" or a tab name "Jan"' }, offset: { type: 'number', minimum: 0 } },
      required: ['id'],
    },
    annotations: readOnly,
  },
  {
    name: 'create_doc',
    description: 'Create a Google Doc in My Drive, optionally with plain text. Returns its id and link.',
    inputSchema: { type: 'object', properties: { title: { type: 'string' }, text: { type: 'string', description: 'plain text' } }, required: ['title'] },
  },
  {
    name: 'append_to_doc',
    description: 'Append plain text on a new line at the end of a Google Doc.',
    inputSchema: { type: 'object', properties: { id: docId, text: { type: 'string', description: 'plain text' } }, required: ['id', 'text'] },
  },
  {
    name: 'replace_in_doc',
    description: 'Replace every occurrence of a text in a Google Doc (all tabs, no regex). Returns how many were replaced.',
    inputSchema: {
      type: 'object',
      properties: { id: docId, find: { type: 'string' }, replace: { type: 'string' }, matchCase: { type: 'boolean', description: 'default true' } },
      required: ['id', 'find', 'replace'],
    },
    annotations: { destructiveHint: true },
  },
  {
    name: 'update_sheet',
    description: 'Write rows into a Google Sheet as if typed (formulas run). mode overwrite (default) writes from the top-left of range; append adds the rows after the last row of the table in range.',
    inputSchema: {
      type: 'object',
      properties: {
        id: sheetId,
        range: { type: 'string', description: 'A1 range, e.g. "Jan!A1" or "Jan"' },
        rows: { type: 'array', items: { type: 'array', items: { type: ['string', 'number', 'boolean', 'null'] } }, description: 'rows of cell values' },
        mode: { type: 'string', enum: ['overwrite', 'append'] },
      },
      required: ['id', 'range', 'rows'],
    },
    annotations: { destructiveHint: true },
  },
  {
    name: 'create_sheet',
    description: 'Create a Google Sheet in My Drive, optionally with tab names and first rows for the first tab. Returns its id, link and tabs.',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        tabs: { type: 'array', items: { type: 'string' } },
        rows: { type: 'array', items: { type: 'array', items: { type: ['string', 'number', 'boolean', 'null'] } }, description: 'rows written at A1 of the first tab' },
      },
      required: ['title'],
    },
  },
];

interface DriveFile {
  id: string;
  name: string;
  mimeType: string;
  modifiedTime?: string;
  size?: string;
  webViewLink?: string;
}

async function drive(ctx: SliceCtx, url: string, init: RequestInit = {}): Promise<Response> {
  if (ctx.credential.type !== 'oauth') throw new Error('gdrive needs an oauth credential');
  const response = await ctx.fetch(url, {
    ...init,
    headers: { Authorization: `Bearer ${ctx.credential.accessToken}`, 'Content-Type': 'application/json' },
  });
  if (!response.ok) throw new Error(`gdrive ${response.status}: ${(await response.text()).slice(0, 200)}`);
  return response;
}

const json = (data: unknown): CallToolResult => ({ content: [{ type: 'text', text: JSON.stringify(data) }] });
const typeOf = (mimeType: string) => Object.keys(TYPES).find((key) => TYPES[key] === mimeType) ?? mimeType;
const quote = (value: string) => `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

function summary(file: DriveFile) {
  return { id: file.id, name: file.name, type: typeOf(file.mimeType), mimeType: file.mimeType, modifiedTime: file.modifiedTime, ...(file.size ? { size: file.size } : {}), url: file.webViewLink };
}

function fileId(value: unknown, name = 'id'): string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{10,}$/.test(value)) throw new Error(`${name} must be a Drive file id`);
  return value;
}

function folderId(value: unknown): string {
  return value === undefined || value === 'root' ? 'root' : fileId(value, 'folderId');
}

function text(args: Record<string, unknown>, key: string, required: boolean): string | undefined {
  const value = args[key];
  if (value === undefined && !required) return undefined;
  if (typeof value !== 'string') throw new Error(`${key} must be a string`);
  if (value.length > MAX_WRITE_CHARS) throw new Error(`${key} is longer than ${MAX_WRITE_CHARS} characters`);
  return value;
}

function pageSize(max: unknown): string {
  return String(Math.min(Math.max(Number(max) || 20, 1), MAX_LIST));
}

async function listFiles(ctx: SliceCtx, params: Record<string, string>): Promise<{ files?: DriveFile[]; incompleteSearch?: boolean; nextPageToken?: string }> {
  return (await drive(ctx, `${DRIVE}/files?${new URLSearchParams({ ...params, ...ALL_DRIVES })}`)).json();
}

async function search(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const terms = ['trashed = false'];
  if (args.text !== undefined) terms.push(`fullText contains ${quote(String(args.text))}`);
  if (args.name !== undefined) terms.push(`name contains ${quote(String(args.name))}`);
  if (args.folderId !== undefined) terms.push(`${quote(folderId(args.folderId))} in parents`);
  if (args.type !== undefined) {
    const mimeType = TYPES[String(args.type)];
    if (!mimeType || args.type === 'drawing') throw new Error('type must be one of doc, sheet, slides, pdf, folder');
    terms.push(`mimeType = ${quote(mimeType)}`);
  }
  if (args.modifiedAfter !== undefined) {
    if (typeof args.modifiedAfter !== 'string' || Number.isNaN(Date.parse(args.modifiedAfter))) throw new Error('modifiedAfter must be an RFC 3339 time');
    terms.push(`modifiedTime > ${quote(args.modifiedAfter)}`);
  }
  if (typeof args.q === 'string' && args.q.trim()) terms.push(`(${args.q})`);
  const list = await listFiles(ctx, {
    q: terms.join(' and '),
    pageSize: pageSize(args.max),
    orderBy: 'modifiedTime desc',
    fields: `files(${FILE_FIELDS}),incompleteSearch`,
  });
  return json({ files: (list.files ?? []).map(summary), incompleteSearch: list.incompleteSearch ?? false });
}

async function listFolder(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const list = await listFiles(ctx, {
    q: `${quote(folderId(args.folderId))} in parents and trashed = false`,
    pageSize: pageSize(args.max),
    orderBy: 'folder,name',
    fields: `files(${FILE_FIELDS}),nextPageToken`,
    ...(typeof args.pageToken === 'string' ? { pageToken: args.pageToken } : {}),
  });
  return json({ files: (list.files ?? []).map(summary), ...(list.nextPageToken ? { nextPageToken: list.nextPageToken } : {}) });
}

async function read(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const id = fileId(args.id);
  const offset = args.offset === undefined ? 0 : Number(args.offset);
  if (!Number.isInteger(offset) || offset < 0) throw new Error('offset must be a whole number ≥ 0');
  const file = (await (await drive(ctx, `${DRIVE}/files/${id}?${new URLSearchParams({ fields: FILE_FIELDS, supportsAllDrives: 'true' })}`)).json()) as DriveFile;
  const base = summary(file);
  if (file.mimeType === TYPES.folder) throw new Error(`${file.name} is a folder; use list_folder`);
  const exportAs = EXPORTS[file.mimeType];
  const rawText = file.mimeType.startsWith('text/') || RAW_TEXT.includes(file.mimeType);
  if (!exportAs && !rawText) return json({ ...base, content: null, offset, note: `${file.mimeType} has no text latchkey can read; open the link in url` });
  if (rawText && Number(file.size) > MAX_RAW_BYTES) return json({ ...base, content: null, offset, note: `larger than ${MAX_RAW_BYTES} bytes; open the link in url` });
  const url = exportAs ? `${DRIVE}/files/${id}/export?${new URLSearchParams({ mimeType: exportAs })}` : `${DRIVE}/files/${id}?alt=media&supportsAllDrives=true`;
  const full = await (await drive(ctx, url)).text();
  const end = offset + MAX_TEXT_CHARS;
  return json({ ...base, content: full.slice(offset, end), offset, ...(end < full.length ? { nextOffset: end } : {}) });
}

async function batchUpdate(ctx: SliceCtx, id: string, request: object): Promise<{ replies?: Array<{ replaceAllText?: { occurrencesChanged?: number } }> }> {
  return (await drive(ctx, `${DOCS}/documents/${id}:batchUpdate`, { method: 'POST', body: JSON.stringify({ requests: [request] }) })).json();
}

async function createDoc(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const title = text(args, 'title', true)!;
  const body = text(args, 'text', false);
  const created = (await (await drive(ctx, `${DOCS}/documents`, { method: 'POST', body: JSON.stringify({ title }) })).json()) as { documentId: string };
  if (body) await batchUpdate(ctx, created.documentId, { insertText: { endOfSegmentLocation: {}, text: body } });
  return json({ id: created.documentId, url: `https://docs.google.com/document/d/${created.documentId}/edit` });
}

async function appendToDoc(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const id = fileId(args.id);
  const body = text(args, 'text', true)!;
  await batchUpdate(ctx, id, { insertText: { endOfSegmentLocation: {}, text: `\n${body}` } });
  return json({ id, appended: body.length });
}

async function replaceInDoc(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const id = fileId(args.id);
  const find = text(args, 'find', true)!;
  const replace = text(args, 'replace', true)!;
  if (!find) throw new Error('find must not be empty');
  const result = await batchUpdate(ctx, id, { replaceAllText: { containsText: { text: find, matchCase: args.matchCase !== false }, replaceText: replace } });
  return json({ id, replaced: result.replies?.[0]?.replaceAllText?.occurrencesChanged ?? 0 });
}

type Cell = string | number | boolean | null;
const tabRange = (title: string) => `'${title.replace(/'/g, "''")}'`;

function a1(value: unknown): string {
  if (typeof value !== 'string' || !value.trim() || value.length > 200) throw new Error('range must be an A1 range like "Jan!A1:D50" or a tab name');
  return value;
}

function rowsOf(value: unknown): Cell[][] {
  const cellOk = (cell: unknown) => cell === null || ['string', 'number', 'boolean'].includes(typeof cell);
  if (!Array.isArray(value) || !value.every((row) => Array.isArray(row) && row.every(cellOk))) throw new Error('rows must be an array of rows of strings, numbers, booleans or null');
  if (JSON.stringify(value).length > MAX_WRITE_CHARS) throw new Error(`rows are longer than ${MAX_WRITE_CHARS} characters`);
  return value as Cell[][];
}

async function listSheets(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const terms = ['trashed = false', `mimeType = ${quote(TYPES.sheet!)}`];
  if (args.name !== undefined) terms.push(`name contains ${quote(String(args.name))}`);
  const list = await listFiles(ctx, { q: terms.join(' and '), pageSize: pageSize(args.max), orderBy: 'modifiedTime desc', fields: `files(${FILE_FIELDS})` });
  return json({ files: (list.files ?? []).map((file) => ({ id: file.id, name: file.name, modifiedTime: file.modifiedTime, url: file.webViewLink })) });
}

async function readSheet(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const id = fileId(args.id);
  const range = args.range === undefined ? undefined : a1(args.range);
  const offset = args.offset === undefined ? 0 : Number(args.offset);
  if (!Number.isInteger(offset) || offset < 0) throw new Error('offset must be a whole number ≥ 0');
  const fields = 'properties.title,sheets.properties(title,gridProperties(rowCount,columnCount))';
  const book = (await (await drive(ctx, `${SHEETS}/${id}?${new URLSearchParams({ fields })}`)).json()) as {
    properties?: { title?: string };
    sheets?: Array<{ properties?: { title?: string; gridProperties?: { rowCount?: number; columnCount?: number } } }>;
  };
  const tabs = (book.sheets ?? []).map(({ properties: p }) => ({ title: p?.title ?? '', rows: p?.gridProperties?.rowCount, columns: p?.gridProperties?.columnCount }));
  const wanted = range ? [range] : tabs.map((tab) => tabRange(tab.title));
  const params = new URLSearchParams(wanted.map((r) => ['ranges', r]));
  const got = (await (await drive(ctx, `${SHEETS}/${id}/values:batchGet?${params}`)).json()) as { valueRanges?: Array<{ range: string; values?: Cell[][] }> };
  const ranges: Array<{ range: string; values: Cell[][] }> = [];
  let index = 0;
  let used = 0;
  let nextOffset: number | undefined;
  for (const { range: name, values: rows = [] } of got.valueRanges ?? []) {
    if (nextOffset !== undefined) break;
    const first = index;
    const start = Math.max(offset - first, 0);
    index += rows.length;
    if (start > 0 && start >= rows.length) continue;
    const values: Cell[][] = [];
    for (let i = start; i < rows.length; i++) {
      const size = JSON.stringify(rows[i]).length + 1;
      if (used > 0 && used + size > MAX_TEXT_CHARS) {
        nextOffset = first + i;
        break;
      }
      used += size;
      values.push(rows[i]!);
    }
    if (values.length || nextOffset === undefined) ranges.push({ range: name, values });
  }
  return json({ id, title: book.properties?.title, url: `https://docs.google.com/spreadsheets/d/${id}/edit`, tabs, ranges, offset, ...(nextOffset !== undefined ? { nextOffset } : {}) });
}

async function writeRows(ctx: SliceCtx, id: string, range: string, rows: Cell[][]): Promise<{ updatedRange?: string; updatedRows?: number; updatedCells?: number }> {
  const url = `${SHEETS}/${id}/values/${encodeURIComponent(range)}?valueInputOption=USER_ENTERED`;
  return (await drive(ctx, url, { method: 'PUT', body: JSON.stringify({ range, majorDimension: 'ROWS', values: rows }) })).json();
}

async function updateSheet(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const id = fileId(args.id);
  const range = a1(args.range);
  const rows = rowsOf(args.rows);
  if (!rows.length) throw new Error('rows must not be empty');
  const mode = args.mode ?? 'overwrite';
  if (mode !== 'overwrite' && mode !== 'append') throw new Error('mode must be overwrite or append');
  let result: { updatedRange?: string; updatedRows?: number; updatedCells?: number };
  if (mode === 'append') {
    const url = `${SHEETS}/${id}/values/${encodeURIComponent(range)}:append?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS`;
    result = ((await (await drive(ctx, url, { method: 'POST', body: JSON.stringify({ majorDimension: 'ROWS', values: rows }) })).json()) as { updates?: typeof result }).updates ?? {};
  } else {
    result = await writeRows(ctx, id, range, rows);
  }
  return json({ id, mode, updatedRange: result.updatedRange, updatedRows: result.updatedRows, updatedCells: result.updatedCells });
}

async function createSheet(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const title = text(args, 'title', true)!;
  const tabs = args.tabs ?? [];
  if (!Array.isArray(tabs) || tabs.length > MAX_LIST || !tabs.every((tab) => typeof tab === 'string' && tab.trim() && tab.length <= 100)) {
    throw new Error(`tabs must be up to ${MAX_LIST} non-empty names of at most 100 characters`);
  }
  const rows = args.rows === undefined ? [] : rowsOf(args.rows);
  const body = { properties: { title }, ...(tabs.length ? { sheets: tabs.map((tab: string) => ({ properties: { title: tab } })) } : {}) };
  const created = (await (await drive(ctx, SHEETS, { method: 'POST', body: JSON.stringify(body) })).json()) as {
    spreadsheetId: string;
    spreadsheetUrl?: string;
    sheets?: Array<{ properties?: { title?: string } }>;
  };
  const titles = (created.sheets ?? []).map((sheet) => sheet.properties?.title ?? '');
  if (rows.length) await writeRows(ctx, created.spreadsheetId, `${tabRange(titles[0] ?? 'Sheet1')}!A1`, rows);
  return json({ id: created.spreadsheetId, url: created.spreadsheetUrl ?? `https://docs.google.com/spreadsheets/d/${created.spreadsheetId}/edit`, tabs: titles });
}

const handlers: Record<string, (ctx: SliceCtx, args: Record<string, unknown>) => Promise<CallToolResult>> = {
  search,
  list_folder: listFolder,
  read,
  list_sheets: listSheets,
  read_sheet: readSheet,
  create_doc: createDoc,
  append_to_doc: appendToDoc,
  replace_in_doc: replaceInDoc,
  update_sheet: updateSheet,
  create_sheet: createSheet,
};

export const gdriveConnector: Connector = {
  listTools: async () => GDRIVE_TOOLS,
  callTool: async (ctx, name, args) => {
    const handler = handlers[name];
    if (!handler) throw new Error(`unknown gdrive tool ${name}`);
    return handler(ctx, args);
  },
};
