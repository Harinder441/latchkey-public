import { z } from 'zod';
import { canUseConfig } from '../access.js';
import type { Deps } from '../app.js';
import { countPending, getProposal, insertProposal, listProposals, loadSnapshot, writeAudit } from '../db.js';
import { MAX_CHANGES, MAX_PENDING, findSecrets, publicConfig, risks, secretError, summarize, validateChanges } from '../proposals.js';
import type { CallToolResult, ClientAccess, Proposal, Tool } from '../types.js';

export const CONFIG_PREFIX = 'latchkey__';

const CHANGES_HELP = `Each change is an object with "op" plus its fields. Unknown fields are refused. Later changes may use names created by earlier ones.
- account.create: name (a-z 0-9 -), kind ("gmail" | "gdrive" | "mcp" | "http" | "secret" | "web"), label?, url (mcp, https), baseUrl (http, https), keyHeader? or keyQuery? (http: how the API key is sent). Lands not connected; the owner connects it in the app. A web account is a site a client's Chrome may open (label = the site); it has nothing to connect.
- account.update: account, rename? (new name), label?, url?, baseUrl?, keyHeader?, keyQuery?. Changing url/baseUrl disconnects its accesses.
- account.delete: account
- access.create: account, name (a-z 0-9 _), level ("read" | "write" | "custom"), tools? (gmail/gdrive/mcp tool names, null = all), methods? (http: GET HEAD POST PUT PATCH DELETE), paths? (http: "/v1/users" covers everything under it; "/v1/*" is a raw prefix. web, required: sites as host[/path] without scheme, one exact host each, e.g. "amazon.in", "admin.shopify.com/store/x"; "*.example.com" adds every subdomain), blockedPaths? (web: pages blocked on every site of the access, e.g. "/checkout"; they win over the sites). Level is ignored on web (always custom). read on gmail = gmail.readonly + search, read; read on gdrive = drive.readonly + search, list_folder, read, list_sheets, read_sheet; write on gdrive = drive.readonly + documents + spreadsheets, all tools; read on http = GET, HEAD; read on mcp = tools marked read-only.
- access.update: access, rename? (new name; its tools become <rename>__*), level?, tools? (full list, null, or {"add": [...], "remove": [...]}), methods?, paths? (full list, null, or {"add", "remove"}), blockedPaths? (web; full list, null, or {"add", "remove"})
A renamed account or access can't be used again under its new name in the same proposal.
- access.delete: access
- client.create: id (a-z 0-9 -), label?, configAccess? ("none" | "read"). The owner gets the key, never you.
- client.update: client, label?, configAccess? ("none" | "read")
- client.revoke: client
- grant.add / grant.remove: client, access (lets a client use an access, or stops it)
Never put keys, tokens or passwords in a proposal: they are refused. The owner pastes credentials in the app.`;

const TOOLS: Array<Tool & { need: 'read' | 'propose' }> = [
  {
    name: `${CONFIG_PREFIX}list_config`,
    need: 'read',
    description:
      'Show latchkey config: accounts (logins), their accesses (a way in at a level: read, write, secret, custom) with status and tools, and clients with what each can use. Never shows keys or tokens. Use it before proposing a change.',
    inputSchema: { type: 'object', properties: { account: { type: 'string', description: 'Only this account (its name).' } } },
    annotations: { readOnlyHint: true },
  },
  {
    name: `${CONFIG_PREFIX}propose_change`,
    need: 'propose',
    description: `Propose a config change for the owner to approve in the latchkey app. Nothing changes until they approve with their passkey; you get a review link to give them. All changes apply together or none do. Max ${MAX_CHANGES} changes, ${MAX_PENDING} waiting proposals per client.\n\n${CHANGES_HELP}`,
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', maxLength: 100, description: 'Short title, e.g. "Let laptop read Shop Gmail".' },
        reason: { type: 'string', maxLength: 1000, description: 'Why this change is needed, in plain words for the owner.' },
        agent: { type: 'string', maxLength: 120, description: 'Who you are, e.g. "Claude Code · Inbox triage".' },
        changes: {
          type: 'array',
          minItems: 1,
          maxItems: MAX_CHANGES,
          description: CHANGES_HELP,
          items: {
            type: 'object',
            properties: {
              op: {
                type: 'string',
                enum: ['account.create', 'account.update', 'account.delete', 'access.create', 'access.update', 'access.delete', 'client.create', 'client.update', 'client.revoke', 'grant.add', 'grant.remove'],
              },
            },
            required: ['op'],
          },
        },
      },
      required: ['title', 'reason', 'changes'],
    },
  },
  {
    name: `${CONFIG_PREFIX}proposal_status`,
    need: 'read',
    description: 'Status of your proposals (pending, applied, rejected with the owner\'s note, failed, expired after 7 days). Without id: your last 20.',
    inputSchema: { type: 'object', properties: { id: { type: 'string', description: 'Proposal id from propose_change.' } } },
    annotations: { readOnlyHint: true },
  },
];

export function configTools(access: ClientAccess): Tool[] {
  return TOOLS.filter((tool) => canUseConfig(access.client, tool.need)).map(({ need: _need, ...tool }) => tool);
}

const proposeInput = z.strictObject({
  title: z.string().min(1).max(100),
  reason: z.string().min(1).max(1000),
  agent: z.string().max(120).optional(),
  changes: z.unknown(),
});

const ok = (value: unknown): CallToolResult => ({ content: [{ type: 'text', text: JSON.stringify(value) }] });
const refused = (errors: string[]): CallToolResult => ({ isError: true, content: [{ type: 'text', text: `Refused:\n${errors.map((e) => `- ${e}`).join('\n')}` }] });
const errorPaths = (errors: string[]) => `refused: ${errors.map((e) => e.split(':')[0]).join(', ')}`.slice(0, 300);

export async function callConfigTool(deps: Deps, access: ClientAccess, name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  const clientId = access.client.id;
  const tool = TOOLS.find((t) => t.name === name);
  const audit = (ok: boolean, detail?: string) => writeAudit(deps.db, { clientId, sliceId: null, door: 'mcp', action: name, ok, ...(detail ? { detail } : {}) });
  if (!tool || !canUseConfig(access.client, tool.need)) {
    await audit(false, 'not granted');
    return { isError: true, content: [{ type: 'text', text: `tool ${name} is not available to this client` }] };
  }

  if (tool.name === `${CONFIG_PREFIX}list_config`) {
    const account = typeof args.account === 'string' ? args.account : undefined;
    const config = publicConfig(await loadSnapshot(deps.db), clientId, account) as { accounts: unknown[] };
    if (account && !config.accounts.length) {
      await audit(false, 'no such account');
      return refused([`account ${account} does not exist`]);
    }
    await audit(true);
    return ok(config);
  }

  if (tool.name === `${CONFIG_PREFIX}proposal_status`) {
    const id = typeof args.id === 'string' ? args.id : undefined;
    if (id) {
      const proposal = await getProposal(deps.db, id);
      if (!proposal || proposal.clientId !== clientId) {
        await audit(false, 'no such proposal');
        return refused([`no proposal ${id} from this client`]);
      }
      await audit(true, proposal.id);
      return ok(statusOf(proposal));
    }
    await audit(true);
    return ok((await listProposals(deps.db, { clientId, limit: 20 })).map(statusOf));
  }

  const secrets = findSecrets(args);
  if (secrets.length) {
    await audit(false, `refused: ${secrets.join(', ')}`.slice(0, 300));
    return refused(secrets.map(secretError));
  }
  const input = proposeInput.safeParse(args);
  if (!input.success) {
    const errors = input.error.issues.map((issue) => `${issue.path.join('.') || '(input)'}: ${issue.message}`);
    await audit(false, errorPaths(errors));
    return refused(errors);
  }
  if ((await countPending(deps.db, clientId)) >= MAX_PENDING) {
    await audit(false, 'refused: too many pending');
    return refused([`${MAX_PENDING} proposals from this client are already waiting; wait for the owner to decide them.`]);
  }
  const snapshot = await loadSnapshot(deps.db);
  const checked = validateChanges(snapshot, input.data.changes);
  const errors = checked.ok ? [] : checked.errors;
  if (checked.ok && checked.changes.some((change) => change.op === 'client.revoke' && change.client === clientId)) errors.push('a client cannot propose revoking itself');
  if (!checked.ok || errors.length) {
    await audit(false, errorPaths(errors));
    return refused(errors);
  }
  const proposal = await insertProposal(deps.db, { clientId, agent: input.data.agent ?? '', title: input.data.title, reason: input.data.reason, changes: checked.changes });
  await audit(true, proposal.id);
  return ok({
    id: proposal.id,
    status: proposal.status,
    reviewUrl: `${deps.env.publicUrl}/admin/approvals/${proposal.id}`,
    summary: summarize(snapshot, checked.changes),
    warnings: risks(snapshot, checked.changes).map((risk) => risk.text),
  });
}

function statusOf(proposal: Proposal) {
  return {
    id: proposal.id,
    title: proposal.title,
    status: proposal.status,
    createdAt: proposal.createdAt,
    ...(proposal.decidedAt ? { decidedAt: proposal.decidedAt } : {}),
    ...(proposal.note ? { note: proposal.note } : {}),
    ...(proposal.error ? { error: proposal.error } : {}),
    changes: proposal.changes,
    ...(proposal.results
      ? { results: proposal.results.map(({ op, name }) => ({ op, name, ...(op === 'client.create' ? { note: `created client ${name}: the owner has the key` } : {}) })) }
      : {}),
    needsConnect: (proposal.results ?? []).filter((result) => result.needsConnect).map((result) => result.name),
  };
}
