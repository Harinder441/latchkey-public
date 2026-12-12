import type { CallToolResult, Connector, SliceCtx, Tool } from '../types.js';

const API = 'https://gmail.googleapis.com/gmail/v1/users/me';
const MAX_SEARCH = 25;
const MAX_BODY_CHARS = 20_000;
const MAX_IDS = 50;

const readOnly = { readOnlyHint: true };
const compose: Tool['inputSchema'] = {
  type: 'object',
  properties: { to: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string', description: 'plain text' } },
  required: ['to', 'subject', 'body'],
};
const labelNames = { type: 'array', items: { type: 'string' }, description: 'label names (see list_labels)' };
const withIds = (extra: Record<string, object> = {}): Tool['inputSchema'] => ({
  type: 'object',
  properties: { ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: MAX_IDS, description: 'message ids from search' }, ...extra },
  required: ['ids'],
});

export const GMAIL_TOOLS: Tool[] = [
  {
    name: 'search',
    description: 'Search mail with Gmail query syntax. Returns id, from, subject, date and snippet per message.',
    inputSchema: { type: 'object', properties: { q: { type: 'string' }, max: { type: 'number', maximum: MAX_SEARCH } }, required: ['q'] },
    annotations: readOnly,
  },
  {
    name: 'read',
    description: 'Read one message by id: headers and plain-text body.',
    inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
    annotations: readOnly,
  },
  { name: 'draft', description: 'Create a draft (not sent).', inputSchema: compose },
  { name: 'send', description: 'Send an email.', inputSchema: compose },
  { name: 'list_labels', description: 'List labels: id, name and type (system or user).', inputSchema: { type: 'object', properties: {} }, annotations: readOnly },
  { name: 'archive', description: 'Archive messages (remove them from the inbox).', inputSchema: withIds() },
  { name: 'mark_read', description: 'Mark messages read, or unread with unread: true.', inputSchema: withIds({ unread: { type: 'boolean' } }) },
  { name: 'star', description: 'Star messages, or unstar them with off: true.', inputSchema: withIds({ off: { type: 'boolean' } }) },
  { name: 'label', description: 'Add or remove labels on messages, by label name.', inputSchema: withIds({ add: labelNames, remove: labelNames }) },
  { name: 'trash', description: 'Move messages to Trash (recoverable there for 30 days).', inputSchema: withIds(), annotations: { destructiveHint: true } },
];

interface Part {
  mimeType?: string;
  headers?: Array<{ name: string; value: string }>;
  body?: { data?: string };
  parts?: Part[];
}

interface Message {
  id: string;
  threadId: string;
  snippet?: string;
  labelIds?: string[];
  payload?: Part;
}

async function gmail<T>(ctx: SliceCtx, path: string, init: RequestInit = {}): Promise<T> {
  if (ctx.credential.type !== 'oauth') throw new Error('gmail needs an oauth credential');
  const response = await ctx.fetch(`${API}${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${ctx.credential.accessToken}`, 'Content-Type': 'application/json' },
  });
  if (!response.ok) throw new Error(`gmail ${response.status}: ${(await response.text()).slice(0, 200)}`);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function header(part: Part | undefined, name: string): string {
  return part?.headers?.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value ?? '';
}

function decode(data: string): string {
  return Buffer.from(data, 'base64url').toString('utf8');
}

function findBody(part: Part | undefined, mimeType: string): string | null {
  if (!part) return null;
  if (part.mimeType === mimeType && part.body?.data) return decode(part.body.data);
  for (const child of part.parts ?? []) {
    const found = findBody(child, mimeType);
    if (found !== null) return found;
  }
  return null;
}

function plainText(payload: Part | undefined): string {
  const text = findBody(payload, 'text/plain');
  if (text !== null) return text;
  const html = findBody(payload, 'text/html') ?? '';
  return html.replace(/<(style|script)[\s\S]*?<\/\1>/gi, '').replace(/<[^>]+>/g, ' ').replace(/[ \t]+/g, ' ').trim();
}

function rawMessage(args: Record<string, unknown>): string {
  const { to, subject, body } = args;
  if (typeof to !== 'string' || typeof subject !== 'string' || typeof body !== 'string') throw new Error('to, subject and body are required strings');
  if (/[\r\n]/.test(to + subject)) throw new Error('to and subject must be one line');
  const mime = [
    `To: ${to}`,
    `Subject: =?UTF-8?B?${Buffer.from(subject).toString('base64')}?=`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    '',
    body,
  ].join('\r\n');
  return Buffer.from(mime).toString('base64url');
}

const json = (data: unknown): CallToolResult => ({ content: [{ type: 'text', text: JSON.stringify(data) }] });

async function search(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  if (typeof args.q !== 'string') throw new Error('q is required');
  const max = Math.min(Math.max(Number(args.max) || 10, 1), MAX_SEARCH);
  const list = await gmail<{ messages?: Array<{ id: string }> }>(ctx, `/messages?${new URLSearchParams({ q: args.q, maxResults: String(max) })}`);
  const meta = '?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date';
  const messages = await Promise.all((list.messages ?? []).map(({ id }) => gmail<Message>(ctx, `/messages/${encodeURIComponent(id)}${meta}`)));
  return json(
    messages.map((m) => ({ id: m.id, from: header(m.payload, 'From'), subject: header(m.payload, 'Subject'), date: header(m.payload, 'Date'), snippet: m.snippet ?? '' })),
  );
}

async function read(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  if (typeof args.id !== 'string') throw new Error('id is required');
  const m = await gmail<Message>(ctx, `/messages/${encodeURIComponent(args.id)}?format=full`);
  const body = plainText(m.payload);
  return json({
    id: m.id,
    threadId: m.threadId,
    labels: m.labelIds ?? [],
    from: header(m.payload, 'From'),
    to: header(m.payload, 'To'),
    cc: header(m.payload, 'Cc'),
    subject: header(m.payload, 'Subject'),
    date: header(m.payload, 'Date'),
    body: body.length > MAX_BODY_CHARS ? `${body.slice(0, MAX_BODY_CHARS)}\n[truncated]` : body,
  });
}

async function draft(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const created = await gmail<{ id: string }>(ctx, '/drafts', { method: 'POST', body: JSON.stringify({ message: { raw: rawMessage(args) } }) });
  return json({ draftId: created.id });
}

async function send(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const sent = await gmail<{ id: string }>(ctx, '/messages/send', { method: 'POST', body: JSON.stringify({ raw: rawMessage(args) }) });
  return json({ id: sent.id });
}

function messageIds(args: Record<string, unknown>): string[] {
  const { ids } = args;
  if (!Array.isArray(ids) || !ids.length || ids.length > MAX_IDS || !ids.every((id) => typeof id === 'string' && id)) throw new Error(`ids must be 1-${MAX_IDS} message ids`);
  return ids as string[];
}

async function modify(ctx: SliceCtx, ids: string[], addLabelIds: string[], removeLabelIds: string[]): Promise<CallToolResult> {
  await gmail<void>(ctx, '/messages/batchModify', { method: 'POST', body: JSON.stringify({ ids, addLabelIds, removeLabelIds }) });
  return json({ modified: ids.length });
}

interface Label {
  id: string;
  name: string;
  type: string;
}

async function labels(ctx: SliceCtx): Promise<Label[]> {
  return (await gmail<{ labels?: Label[] }>(ctx, '/labels')).labels ?? [];
}

async function label(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const ids = messageIds(args);
  const all = await labels(ctx);
  const toIds = (names: unknown): string[] => {
    if (names === undefined) return [];
    if (!Array.isArray(names)) throw new Error('add and remove must be lists of label names');
    return names.map((name) => all.find((l) => l.name === name || l.id === name)?.id ?? fail(`no label named ${String(name)}; see list_labels`));
  };
  const add = toIds(args.add);
  const remove = toIds(args.remove);
  if (!add.length && !remove.length) throw new Error('give add or remove');
  return modify(ctx, ids, add, remove);
}

async function trash(ctx: SliceCtx, args: Record<string, unknown>): Promise<CallToolResult> {
  const ids = messageIds(args);
  for (const id of ids) await gmail(ctx, `/messages/${encodeURIComponent(id)}/trash`, { method: 'POST' });
  return json({ trashed: ids.length });
}

function fail(message: string): never {
  throw new Error(message);
}

const handlers: Record<string, (ctx: SliceCtx, args: Record<string, unknown>) => Promise<CallToolResult>> = {
  search,
  read,
  draft,
  send,
  list_labels: async (ctx) => json((await labels(ctx)).map(({ id, name, type }) => ({ id, name, type }))),
  archive: (ctx, args) => modify(ctx, messageIds(args), [], ['INBOX']),
  mark_read: (ctx, args) => (args.unread === true ? modify(ctx, messageIds(args), ['UNREAD'], []) : modify(ctx, messageIds(args), [], ['UNREAD'])),
  star: (ctx, args) => (args.off === true ? modify(ctx, messageIds(args), [], ['STARRED']) : modify(ctx, messageIds(args), ['STARRED'], [])),
  label,
  trash,
};

export const gmailConnector: Connector = {
  listTools: async () => GMAIL_TOOLS,
  callTool: async (ctx, name, args) => {
    const handler = handlers[name];
    if (!handler) throw new Error(`unknown gmail tool ${name}`);
    return handler(ctx, args);
  },
};
