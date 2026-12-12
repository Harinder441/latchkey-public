import { html, raw } from 'hono/html';
import { googleScopes } from '../oauth/google.js';
import type { DiffLine, Risk } from '../proposals.js';
import type { Account, AccountKind, AuditEntry, Change, Client, ConfigAccess, Door, GrantedSlice, Proposal, Tool } from '../types.js';
import {
  ago,
  avatar,
  clock,
  CONFIG_ACCESS,
  COPY_SCRIPT,
  dayLabel,
  diffBlock,
  type Html,
  icon,
  jsonScript,
  KINDS,
  kindIcon,
  layout,
  LEVEL,
  levelChip,
  note,
  shortDate,
  status,
  WEBAUTHN_BUNDLE,
  worst,
} from './ui.js';

export type AuditRow = AuditEntry & { at: Date };
export type Grant = { clientId: string; sliceId: string };

const DOOR_LABEL: Record<Door, string> = { mcp: 'MCP', proxy: 'API', secret: 'Secret', admin: 'Admin', browser: 'Browser' };

const accountTitle = (account: Account) => account.label || account.name;
const accessTitle = ({ slice, account }: GrantedSlice) => `${accountTitle(account)} · ${LEVEL[slice.level]}`;
const accountHref = (account: Account) => `/admin/accounts/${encodeURIComponent(account.name)}`;
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : word.endsWith('s') ? 'es' : 's'}`;

function activityRow(row: AuditRow, sliceNames: Map<string, string>): Html {
  const sliceName = row.sliceId ? sliceNames.get(row.sliceId) : undefined;
  const action = sliceName && !row.action.includes(sliceName) ? `${row.action} ${sliceName}` : row.action;
  return html`<li class="act">
    <span class="at">${clock(row.at)}</span><span class="${row.ok ? 'ok' : 'no'}">${icon(row.ok ? 'check' : 'x')}</span>
    <span class="w"><span class="a"><span class="door">${DOOR_LABEL[row.door]}</span>${action}</span><span class="d">${row.detail ?? ''}</span></span>
    <span class="who mono">${row.clientId ?? (row.door === 'admin' ? 'you' : '—')}</span>
  </li>`;
}

function activityList(rows: AuditRow[], sliceNames: Map<string, string>, empty = 'No calls yet.'): Html {
  return html`<ul class="list card" style="padding:4px 12px">${rows.length ? rows.map((row) => activityRow(row, sliceNames)) : html`<li class="empty">${empty}</li>`}</ul>`;
}

const PASSKEY_SCRIPT = `
const { startRegistration, startAuthentication } = SimpleWebAuthnBrowser;
const button = document.getElementById('go');
const status = document.getElementById('status');
const mode = button.dataset.mode;
async function post(path, body) {
  const res = await fetch(path + location.search, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}
button.addEventListener('click', async () => {
  status.textContent = '';
  try {
    const optionsJSON = await post('/admin/' + mode + '/options');
    const response = mode === 'setup' ? await startRegistration({ optionsJSON }) : await startAuthentication({ optionsJSON });
    await post('/admin/' + mode + '/verify', response);
    const next = new URLSearchParams(location.search).get('next') || '';
    location.href = /^\\/admin\\/[A-Za-z0-9/_-]*$/.test(next) ? next : '/admin';
  } catch (error) {
    status.textContent = error.message;
  }
});
`;

export function PasskeyPage(props: { mode: 'setup' | 'login' }): Html {
  const setup = props.mode === 'setup';
  return layout(
    { title: setup ? 'Register a passkey' : 'Log in', nav: false },
    html`<div class="login card pad">
        <div class="passkey">
          <div class="ring">${icon('face')}</div>
          <h2>${setup ? 'Register a passkey' : 'Unlock latchkey'}</h2>
          <p class="muted" style="font-size:var(--t-s);margin:0">
            ${setup ? 'Create a passkey on this device for the latchkey admin. Add one per device you approve from.' : 'Use your passkey (Face ID / Touch ID) to open the admin.'}
          </p>
        </div>
        <div class="wiz-foot"><button id="go" class="btn go lg" style="width:100%" data-mode="${props.mode}">${setup ? 'Create passkey' : 'Log in with passkey'}</button></div>
        <p id="status" style="color:var(--red-ink);font-size:var(--t-s)"></p>
      </div>
      ${WEBAUTHN_BUNDLE}
      <script>${raw(PASSKEY_SCRIPT)}</script>`,
  );
}

export function NoPasskeyPage(): Html {
  return layout(
    { title: 'No passkey yet', nav: false },
    html`<div class="login card pad">
      <h1 style="font-size:var(--t-xl);margin-bottom:10px">No passkey yet</h1>
      <p class="muted" style="font-size:var(--t-s)">No passkey is registered yet, so there is nothing to log in with.</p>
      <p style="font-size:var(--t-s)">Open your setup link instead: <code>/admin/setup?token=&lt;ADMIN_SETUP_TOKEN&gt;</code>, then press <b>Create passkey</b>.</p>
    </div>`,
  );
}

export function MessagePage(props: { title: string; body: string; back: string; backLabel?: string; ok?: boolean }): Html {
  return layout(
    { title: props.title, nav: false },
    html`<div class="login card pad">
      <h1 style="font-size:var(--t-xl);margin-bottom:12px">${props.title}</h1>
      ${note(props.ok ? 'good' : 'warn', props.body)}
      <div class="wiz-foot"><a class="btn go" href="${props.back}">${icon('back')}${props.backLabel ?? 'Back to admin'}</a></div>
    </div>`,
  );
}

/* ---------- Home ---------- */

export interface HomeProps {
  accounts: Account[];
  slices: GrantedSlice[];
  clients: Client[];
  grants: Grant[];
  pending: Proposal[];
  recent: AuditRow[];
  today: { calls: number; failed: number };
  lastCall: AuditRow | null;
  sliceNames: Map<string, string>;
}

export function HomePage(props: HomeProps): Html {
  const attention = props.slices.filter(({ slice }) => slice.status === 'reconnect' || slice.status === 'error');
  const notConnected = props.slices.filter(({ slice }) => slice.status === 'disconnected');
  const connected = props.slices.filter(({ slice }) => slice.status === 'ok').length;
  const needs = props.pending.length + attention.length + notConnected.length;
  const clients = props.clients.filter((client) => !client.revokedAt);
  const headline = needs ? `${needs} ${needs === 1 ? 'thing needs' : 'things need'} you` : 'All good';
  return layout(
    { title: 'Home', tab: 'home', pending: props.pending.length },
    html`<div class="head">
        <h1>${headline}</h1>
        <div class="r"><a class="btn go" href="/admin/accounts/new">${icon('plus')}Add account</a></div>
        <div class="sub">
          ${plural(props.accounts.length, 'account')} · ${plural(clients.length, 'client')}
          ${props.lastCall ? ` · last call ${clock(props.lastCall.at)}${props.lastCall.clientId ? ` from ${props.lastCall.clientId}` : ''}` : ''}
        </div>
      </div>
      <div class="stats">
        <a class="card stat" href="/admin/accounts"><div class="n">${connected}<span class="faint" style="font-size:16px">/${props.slices.length}</span></div><div class="l">Connected</div></a>
        <a class="card stat ${attention.length ? 'bad' : ''}" href="/admin/accounts"><div class="n">${attention.length}</div><div class="l">Need fixing</div></a>
        <a class="card stat ${props.pending.length ? 'warn' : ''}" href="/admin/approvals"><div class="n">${props.pending.length}</div><div class="l">Waiting for approval</div></a>
        <a class="card stat" href="/admin/activity"><div class="n">${props.today.calls}</div><div class="l">Calls today · ${props.today.failed} failed</div></a>
      </div>
      <div class="grid2">
        <div>
          <section class="sec">
            <h2>Needs you</h2>
            ${props.pending.map(
              (p) => html`<a class="need ask" href="/admin/approvals/${p.id}">${avatar(p.clientId)}
                <span><div class="t">${p.title}</div><div class="s">Proposed by ${p.clientId} · ${ago(p.createdAt)}</div></span><span class="btn sm">Review</span></a>`,
            )}
            ${attention.map(
              (g) => html`<a class="need ${g.slice.status === 'error' ? 'stop' : ''}" href="${accountHref(g.account)}?connect=1">${kindIcon(g.account.kind)}
                <span><div class="t">${accessTitle(g)}</div><div class="s">${g.slice.lastError ?? STATUS_HINT[g.slice.status]}</div></span>
                <span class="btn sm ${g.slice.status === 'reconnect' ? 'go' : ''}">${g.slice.status === 'reconnect' ? 'Reconnect' : 'Open'}</span></a>`,
            )}
            ${notConnected.map(
              (g) => html`<a class="need" href="${accountHref(g.account)}?connect=1">${kindIcon(g.account.kind)}
                <span><div class="t">${accessTitle(g)}</div><div class="s">Not connected yet. Agents can't use it until you connect it.</div></span><span class="btn sm go">Connect</span></a>`,
            )}
            ${needs ? '' : html`<div class="card allgood">${icon('shield')}Everything is connected and nothing is waiting.</div>`}
          </section>
          <section class="sec">
            <h2>Recent activity <a class="more" href="/admin/activity">All activity ›</a></h2>
            ${activityList(props.recent, props.sliceNames)}
          </section>
        </div>
        <div>
          <section class="sec">
            <h2>Accounts <a class="more" href="/admin/accounts">Manage ›</a></h2>
            <div class="card">
              ${props.accounts.map((account) => {
                const own = props.slices.filter((g) => g.account.id === account.id).map((g) => g.slice.status);
                return html`<a class="acct" href="${accountHref(account)}" style="padding:10px 14px">${kindIcon(account.kind)}
                  <span><div class="n">${accountTitle(account)}</div><div class="lbl mono">${account.name}</div></span>${status(worst(own))}</a>`;
              })}
              ${props.accounts.length ? '' : html`<div class="empty">No accounts yet.</div>`}
            </div>
          </section>
          <section class="sec">
            <h2>Clients <a class="more" href="/admin/clients">Manage ›</a></h2>
            <div class="card pad" style="display:grid;gap:10px">
              ${clients.map(
                (client) => html`<a href="/admin/clients/${client.id}" style="display:flex;gap:10px;align-items:center;text-decoration:none;font-size:var(--t-s)">
                  <span class="dot ${seenRecently(client) ? 'ok' : 'disconnected'}"></span><b class="mono">${client.id}</b>
                  <span class="muted">${plural(props.grants.filter((g) => g.clientId === client.id).length, 'access')}</span>
                  <span class="faint" style="margin-left:auto;font-size:var(--t-xs)">seen ${ago(client.lastSeenAt)}</span></a>`,
              )}
              ${clients.length ? '' : html`<div class="muted" style="font-size:var(--t-s)">No clients yet.</div>`}
            </div>
          </section>
        </div>
      </div>`,
  );
}

const STATUS_HINT = { ok: '', disconnected: 'Not connected yet.', reconnect: 'Sign in again to continue.', error: 'The last call failed.' } as const;
const seenRecently = (client: Client) => Boolean(client.lastSeenAt && Date.now() - client.lastSeenAt.getTime() < 24 * 60 * 60 * 1000);

/* ---------- Accounts ---------- */

export function AccountsPage(props: { accounts: Account[]; slices: GrantedSlice[]; grants: Grant[]; pending: number }): Html {
  return layout(
    { title: 'Accounts', tab: 'accounts', pending: props.pending },
    html`<div class="head">
        <h1>Accounts</h1>
        <div class="r"><a class="btn go" href="/admin/accounts/new">${icon('plus')}Add account</a></div>
        <div class="sub">One account = one real login. Each has one or more <b>accesses</b> (read only, read &amp; write) that you hand to clients.</div>
      </div>
      <div class="card">
        ${props.accounts.map((account) => {
          const own = props.slices.filter((g) => g.account.id === account.id);
          const users = [...new Set(props.grants.filter((g) => own.some((o) => o.slice.id === g.sliceId)).map((g) => g.clientId))];
          return html`<a class="acct" href="${accountHref(account)}">${kindIcon(account.kind)}
            <span>
              <div class="n">${accountTitle(account)} <span class="chip" style="margin-left:4px">${KINDS[account.kind].label}</span></div>
              <div class="lbl mono">${account.name}</div>
              <div class="levels">${own.map(({ slice }) => html`<span class="lvl"><span class="dot ${slice.status}"></span>${LEVEL[slice.level]}</span>`)}</div>
            </span>
            <span class="used">${users.length ? html`Used by<br /><b class="mono">${users.join(', ')}</b>` : 'Not used yet'}</span></a>`;
        })}
        ${props.accounts.length ? '' : html`<div class="empty">No accounts yet. Add your first one.</div>`}
      </div>`,
  );
}

/* ---------- Add account wizard ---------- */

export type WizardStep = 'kind' | 'details' | 'access' | 'who';
export interface WizardState {
  kind: AccountKind | null;
  label: string;
  name: string;
  url: string;
  baseUrl: string;
  keyHow: 'bearer' | 'header' | 'query';
  keyName: string;
  levels: Array<'read' | 'write'>;
}

const WIZ_STEPS = ['Kind', 'Details', 'Access', 'Who', 'Connect'];
const STEP_INDEX: Record<WizardStep, number> = { kind: 0, details: 1, access: 2, who: 3 };

const ACCESS_CHOICES: Record<Exclude<AccountKind, 'secret'>, Array<['read' | 'write', string, string]>> = {
  gmail: [
    ['read', "Search and read email. Google is asked for read-only permission, so even a bug here can't send.", 'Tools: search, read · Google permission: gmail.readonly'],
    ['write', 'Also write drafts and send email as you.', 'Tools: search, read, draft, send · Google permission: gmail.modify'],
  ],
  gdrive: [
    ['read', 'Search, list and read files and Sheets. Google is asked for read-only permission.', 'Tools: search, list_folder, read, list_sheets, read_sheet · Google permission: drive.readonly'],
    [
      'write',
      "Also create Google Docs and Sheets and write into them. Can't delete, move or share files.",
      'Tools: all read tools, create_doc, append_to_doc, replace_in_doc, update_sheet, create_sheet · Google permission: drive.readonly + documents + spreadsheets',
    ],
  ],
  mcp: [
    ['read', 'Only the tools the server marks read-only.', 'Picked from the server’s own read-only flags when you connect'],
    ['write', 'Every tool, including create and update.', 'All tools · you can untick single tools later'],
  ],
  http: [
    ['read', 'GET and HEAD only.', 'You can limit it to some paths later, e.g. /v1/forecast'],
    ['write', 'Every method (POST, PUT, DELETE…).', 'You can limit it to some paths later'],
  ],
  web: [],
};

function hiddenState(state: WizardState, omit: Array<keyof WizardState> = []): Html {
  const fields = (Object.keys(state) as Array<keyof WizardState>).filter((key) => !omit.includes(key));
  return html`${fields.map((key) => {
    const value = state[key];
    if (Array.isArray(value)) return value.map((item) => html`<input type="hidden" name="${key}" value="${item}" />`);
    return value ? html`<input type="hidden" name="${key}" value="${value}" />` : '';
  })}`;
}

export function wizardQuery(state: WizardState, step: WizardStep): string {
  const query = new URLSearchParams({ step });
  for (const [key, value] of Object.entries(state)) for (const item of [value].flat()) if (item) query.append(key, String(item));
  return `/admin/accounts/new?${query}`;
}

export function WizardPage(props: { step: WizardStep; state: WizardState; machineName: string; clients: Client[]; error?: string; pending: number }): Html {
  const { step, state } = props;
  const index = STEP_INDEX[step];
  const kind = state.kind;
  const steps = html`<div class="steps">${WIZ_STEPS.map((title, i) => html`<span class="stp ${i === index ? 'on' : i < index ? 'done' : ''}"><i>${i < index ? '✓' : i + 1}</i>${title}</span>`)}</div>`;
  const prev: WizardStep | null = step === 'details' ? 'kind' : step === 'access' ? 'details' : step === 'who' ? (kind === 'secret' ? 'details' : 'access') : null;
  const foot = (label = 'Continue') => html`<div class="wiz-foot">
    ${prev ? html`<a class="btn" href="${wizardQuery(state, prev)}">${icon('back')}Back</a>` : ''}
    <div class="r"><a class="btn quiet" href="/admin/accounts">Cancel</a><button class="btn go">${label}${icon('next')}</button></div>
  </div>`;
  const error = props.error ? html`<div style="margin-bottom:14px">${note('stop', props.error)}</div>` : '';
  const frame = { title: 'Add account', tab: 'accounts' as const, pending: props.pending };

  if (step === 'kind' || !kind) {
    return layout(
      frame,
      html`<div class="head"><h1>Add account</h1></div>
        <div class="wiz">${steps}
          <h2 style="font-size:var(--t-l);margin-bottom:12px">What do you want to connect?</h2>
          <form method="get" action="/admin/accounts/new" class="kinds">
            <input type="hidden" name="step" value="details" />
            ${(Object.keys(KINDS) as AccountKind[]).filter((k) => k !== 'web').map(
              (k) => html`<button class="kind" name="kind" value="${k}" aria-pressed="${state.kind === k}">${kindIcon(k)}<b>${KINDS[k].label}</b><span>${KINDS[k].blurb}</span></button>`,
            )}
          </form>
        </div>`,
    );
  }

  const title = html`<div class="head"><h1>Add ${KINDS[kind].label}</h1></div>`;

  if (step === 'details') {
    const placeholder = { gmail: 'Side project', gdrive: 'Personal', mcp: 'Linear', http: 'OpenWeather', secret: 'Prod read replica', web: '' }[kind];
    return layout(
      frame,
      html`${title}
        <form class="wiz" method="get" action="/admin/accounts/new">${steps}${error}
          <input type="hidden" name="step" value="${kind === 'secret' ? 'who' : 'access'}" />
          <input type="hidden" name="kind" value="${kind}" />
          ${hiddenState(state, ['kind', 'label', 'name', 'url', 'baseUrl', 'keyHow', 'keyName'])}
          <h2 style="font-size:var(--t-l);margin-bottom:14px">${KINDS[kind].label} details</h2>
          <label class="f">Nickname<input class="in" name="label" value="${state.label}" placeholder="${placeholder}" required maxlength="80" />
            <span class="hint">How it shows up here, e.g. the address or workspace.</span></label>
          <label class="f">Name agents see <span class="hint">optional; made from the nickname when empty</span>
            <input class="in mono" name="name" value="${state.name}" placeholder="${kind === 'gmail' ? 'gmail-side-project' : kind === 'gdrive' ? 'gdrive-personal' : 'linear'}" pattern="[a-z0-9][a-z0-9\\-]{0,30}" />
            <span class="hint">a–z, 0–9 and dashes. Agents see tools as <code>&lt;name&gt;_read__tool</code>.</span></label>
          ${googleScopes(kind) ? note('info', 'You pick the Google account when you connect; latchkey reads the address from Google, so there is nothing to type here.', 'mail') : ''}
          ${kind === 'mcp'
            ? html`<label class="f">Server URL<input class="in" name="url" type="url" value="${state.url}" placeholder="https://mcp.linear.app/mcp" required />
                <span class="hint">The remote MCP endpoint (streamable HTTP). Its tools appear after you connect.</span></label>`
            : ''}
          ${kind === 'http'
            ? html`<label class="f">Base URL<input class="in" name="baseUrl" type="url" value="${state.baseUrl}" placeholder="https://api.example.com" required /></label>
                <label class="f">How does the API want the key?
                  <select class="in" name="keyHow">
                    <option value="bearer" ${state.keyHow === 'bearer' ? 'selected' : ''}>Authorization: Bearer &lt;key&gt;</option>
                    <option value="header" ${state.keyHow === 'header' ? 'selected' : ''}>A header (e.g. x-api-key)</option>
                    <option value="query" ${state.keyHow === 'query' ? 'selected' : ''}>A query parameter (e.g. ?appid=)</option>
                  </select></label>
                <label class="f">Header or parameter name <span class="hint">not needed for Bearer</span><input class="in mono" name="keyName" value="${state.keyName}" placeholder="x-api-key" pattern="[A-Za-z0-9\\-]{1,64}" /></label>`
            : ''}
          ${kind === 'secret' ? note('warn', 'A secret has one level: whoever you give it to gets the raw value. Use it only when there is no API or MCP way. You paste the value after this, on the account page; every checkout is logged.') : ''}
          ${foot()}
        </form>`,
    );
  }

  if (step === 'access' && kind !== 'secret') {
    return layout(
      frame,
      html`${title}
        <form class="wiz" method="get" action="/admin/accounts/new">${steps}${error}
          <input type="hidden" name="step" value="who" />
          ${hiddenState(state, ['levels'])}
          <h2 style="font-size:var(--t-l);margin-bottom:4px">What may agents do with it?</h2>
          <p class="muted" style="font-size:var(--t-s);margin:0 0 14px">
            Pick one or both. Each becomes its own <b>access</b> with its own sign-in, so you can give read to one machine and write to another.
            Agents see it as <code>${props.machineName}</code>.
          </p>
          ${ACCESS_CHOICES[kind].map(
            ([level, text, extra]) => html`<label class="choice"><input type="checkbox" name="levels" value="${level}" ${state.levels.includes(level) ? 'checked' : ''} />
              <b>${LEVEL[level]} ${level === 'read' ? html`<span class="chip read">recommended</span>` : ''}</b><span class="d">${text}</span><span class="x">${extra}</span></label>`,
          )}
          ${foot()}
        </form>`,
    );
  }

  const levels: Array<'read' | 'write' | 'secret'> = kind === 'secret' ? ['secret'] : state.levels;
  const clients = props.clients.filter((client) => !client.revokedAt);
  return layout(
    frame,
    html`${title}
      <form class="wiz" method="post" action="/admin/accounts/new">${steps}${error}
        ${hiddenState(state)}
        <h2 style="font-size:var(--t-l);margin-bottom:4px">Who can use it?</h2>
        <p class="muted" style="font-size:var(--t-s);margin:0 0 14px">Optional. You can change this any time from the account or Clients page.</p>
        ${levels.map(
          (level) => html`<div class="card pad" style="margin-bottom:10px">
            <div style="font-weight:700;margin-bottom:10px">${LEVEL[level]}</div>
            <div class="picks">
              ${clients.map((client) => html`<label class="pick"><input type="checkbox" name="who" value="${level}|${client.id}" />${client.id}</label>`)}
              ${clients.length ? '' : html`<span class="muted" style="font-size:var(--t-s)">No clients yet.</span>`}
            </div>
          </div>`,
        )}
        <p class="muted" style="font-size:var(--t-xs)">Next you connect it on the account page. Tools appear after you connect.</p>
        ${foot('Create and connect')}
      </form>`,
  );
}

/* ---------- Account detail ---------- */

export interface AccountProps {
  account: Account;
  slices: GrantedSlice[];
  clients: Client[];
  grants: Grant[];
  recent: AuditRow[];
  sliceNames: Map<string, string>;
  tools: Map<string, Tool[]>;
  connect: boolean;
  googleReady: boolean;
  pending: number;
  flash?: string;
}

function permission(g: GrantedSlice): Html {
  const { slice, account } = g;
  const google = googleScopes(account.kind);
  if (google) {
    const scope = slice.scope || (slice.level === 'write' ? google.scopes.write : google.scopes.read);
    const short = shortScopes(scope);
    return html`${short}${scope === google.scopes.read ? html` <span class="muted">— Google itself refuses writes</span>` : ''}${slice.scope ? '' : html` <span class="faint">(asked when you connect)</span>`}`;
  }
  if (account.kind === 'web') return html`No login stored. Chrome on the clients below opens these sites; the blocked pages win over them.`;
  if (account.kind === 'mcp') return html`Sign-in with the server${slice.scope ? html` · scope <code>${slice.scope}</code>` : ''}`;
  if (account.kind === 'http') {
    const how = account.config.keyHeader ? html`header <code>${account.config.keyHeader}</code>` : account.config.keyQuery ? html`query parameter <code>${account.config.keyQuery}</code>` : html`<code>Authorization: Bearer</code>`;
    return html`API key, sent as ${how}`;
  }
  return html`Raw value, stored encrypted`;
}

const shortScopes = (scope: string) => scope.replaceAll('https://www.googleapis.com/auth/', '').split(' ').join(' + ');

function connectPanel(g: GrantedSlice, googleReady: boolean): Html {
  const { slice, account } = g;
  const action = `/admin/slices/${slice.id}/credential`;
  const connected = slice.status === 'ok';
  const google = googleScopes(account.kind);
  if (google) {
    if (!googleReady)
      return note(
        'warn',
        html`Google OAuth is not set up yet: create a Google Cloud OAuth client (Web application, redirect URI <code>&lt;PUBLIC_URL&gt;/oauth/callback</code>), set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in Vercel and redeploy.`,
      );
    return html`<form method="post" action="/oauth/google/start" class="row">
      <input type="hidden" name="slice" value="${slice.id}" />
      <button class="btn go">${icon(KINDS[account.kind].icon)}${connected ? 'Reconnect with Google' : 'Connect with Google'}</button>
      <span class="muted" style="font-size:var(--t-xs)">Opens Google; pick the account and allow ${slice.level === 'write' ? `${shortScopes(google.scopes.write)} (tick every box)` : 'read-only access'}.</span>
    </form>`;
  }
  if (account.kind === 'mcp')
    return html`<form method="post" action="/oauth/mcp/start" class="row">
        <input type="hidden" name="slice" value="${slice.id}" />
        <button class="btn go">${icon('key')}${connected ? 'Sign in again' : 'Sign in'}</button>
        <span class="muted" style="font-size:var(--t-xs)">Opens the server’s sign-in page (OAuth). Tools appear after you connect.</span>
      </form>
      <details class="more" style="margin-top:10px">
        <summary class="btn sm quiet">Other ways: static token or public server</summary>
        <form method="post" action="${action}" class="row">
          <input type="hidden" name="type" value="bearer" />
          <input class="in" type="password" name="token" placeholder="Paste a bearer token" autocomplete="off" required />
          <button class="btn">Save token</button>
        </form>
        <form method="post" action="${action}" class="row" style="margin-top:8px">
          <input type="hidden" name="type" value="none" /><button class="btn sm">Public server (no sign-in)</button>
        </form>
      </details>`;
  if (account.kind === 'http')
    return html`<form method="post" action="${action}" class="row">
      <input type="hidden" name="type" value="apiKey" />
      <input class="in" type="password" name="key" placeholder="Paste API key" autocomplete="off" required />
      <button class="btn go">${connected ? 'Replace key' : 'Save key'}</button>
    </form>
    <p class="muted" style="font-size:var(--t-xs);margin:8px 0 0">Stored encrypted; never shown again.</p>`;
  return html`<form method="post" action="${action}">
    <input type="hidden" name="type" value="secret" />
    <textarea class="in" name="value" placeholder="Paste the value" autocomplete="off" required></textarea>
    <div class="row" style="margin-top:8px"><button class="btn go">${connected ? 'Replace secret' : 'Save secret'}</button>
      <span class="muted" style="font-size:var(--t-xs)">Stored encrypted; never shown again.</span></div>
  </form>`;
}

function toolsBlock(g: GrantedSlice, tools: Tool[]): Html {
  const { slice, account } = g;
  if (!tools.length) return html`<span class="muted" style="font-size:var(--t-s)">Tools appear after you connect.</span>`;
  const on = (name: string) => !slice.tools || slice.tools.includes(name);
  const count = tools.filter((tool) => on(tool.name)).length;
  const editable = account.kind === 'mcp';
  const list = html`<div class="tools">${tools.map(
    (tool) => html`<label class="tool ${on(tool.name) ? '' : 'off'}"><input type="checkbox" name="tool" value="${tool.name}" ${on(tool.name) ? 'checked' : ''} ${editable ? '' : 'disabled'} />${tool.name}${tool.annotations?.readOnlyHint ? html`<span class="ro">read</span>` : ''}</label>`,
  )}</div>`;
  if (!editable) return html`<span class="muted" style="font-size:var(--t-xs)">${count} of ${tools.length}</span>${list}`;
  return html`<div class="ctl"><span class="muted" style="font-size:var(--t-xs)">${count} of ${tools.length}</span>
    <form method="post" action="/admin/slices/${slice.id}/readonly" class="inline"><button class="btn sm quiet">Read-only preset</button></form>
    <form method="post" action="/admin/slices/${slice.id}/refresh" class="inline"><button class="btn sm quiet">${icon('refresh')}Refresh</button></form></div>
    <form method="post" action="/admin/slices/${slice.id}/tools">${list}<button class="btn sm" style="margin-top:6px">Save tools</button></form>`;
}

function accessCard(g: GrantedSlice, props: AccountProps): Html {
  const { slice, account } = g;
  const users = props.grants.filter((grant) => grant.sliceId === slice.id).map((grant) => grant.clientId);
  const clients = props.clients.filter((client) => !client.revokedAt);
  const showConnect = account.kind !== 'web' && (props.connect || slice.status !== 'ok');
  const tools = props.tools.get(slice.id) ?? [];
  return html`<section class="card access" id="access-${slice.name}">
    <div class="access-h"><h3>${LEVEL[slice.level]}</h3>${status(slice.status)}<span class="chip">${slice.name}</span></div>
    ${slice.lastError ? html`<div style="margin-top:12px">${note(slice.status === 'error' ? 'stop' : 'warn', slice.lastError)}</div>` : ''}
    ${showConnect
      ? html`<div class="connect"><div style="font-weight:700;margin-bottom:8px">${slice.status === 'ok' ? 'Reconnect' : 'Connect'}</div>${connectPanel(g, props.googleReady)}</div>`
      : account.kind === 'web'
        ? ''
        : html`<details class="more" style="margin-top:12px"><summary class="btn sm">${icon('refresh')}Reconnect</summary><div class="connect">${connectPanel(g, props.googleReady)}</div></details>`}
    <dl class="kv">
      <dt>Permission</dt><dd>${permission(g)}</dd>
      ${account.kind === 'mcp' || googleScopes(account.kind) ? html`<dt>Tools agents see</dt><dd>${toolsBlock(g, tools)}</dd>` : ''}
      ${account.kind === 'http'
        ? html`<dt>Allowed calls</dt><dd>
            <span class="chips">${(slice.methods ?? ['GET', 'HEAD']).map((m) => html`<span class="chip">${m}</span>`)}</span>
            <div class="chips" style="margin-top:6px">${slice.paths ? slice.paths.map((p) => html`<span class="chip">${p}</span>`) : html`<span class="muted" style="font-size:var(--t-xs)">every path</span>`}</div>
            <details class="more" style="margin-top:6px"><summary class="btn sm quiet">${icon('edit')}Change</summary>
              <form method="post" action="/admin/slices/${slice.id}/calls">
                <label class="f">Methods <span class="hint">comma separated; empty = GET, HEAD</span><input class="in mono" name="methods" value="${(slice.methods ?? []).join(', ')}" /></label>
                <label class="f">Paths <span class="hint">one per line; a path covers everything under it, a trailing * is a raw prefix; empty = every path</span><textarea class="in" name="paths">${(slice.paths ?? []).join('\n')}</textarea></label>
                <button class="btn sm">Save</button>
              </form>
            </details></dd>`
        : ''}
      ${account.kind === 'web'
        ? html`<dt>Sites</dt><dd>
            <div class="chips">${(slice.paths ?? []).map((p) => html`<span class="chip">${p}</span>`)}</div></dd>
            <dt>Blocked pages</dt><dd>
            <div class="chips">${slice.blockedPaths?.length ? slice.blockedPaths.map((p) => html`<span class="chip">${p}</span>`) : html`<span class="muted" style="font-size:var(--t-xs)">none</span>`}</div>
            <details class="more" style="margin-top:6px"><summary class="btn sm quiet">${icon('edit')}Change</summary>
              <form method="post" action="/admin/slices/${slice.id}/sites">
                <label class="f">Sites <span class="hint">one per line, host[/path] without https://; *.example.com adds every subdomain</span><textarea class="in" name="paths">${(slice.paths ?? []).join('\n')}</textarea></label>
                <label class="f">Blocked pages <span class="hint">one per line, a path like /checkout; blocked on every site above</span><textarea class="in" name="blockedPaths">${(slice.blockedPaths ?? []).join('\n')}</textarea></label>
                <button class="btn sm">Save</button>
              </form>
            </details></dd>`
        : ''}
      <dt>Used by</dt><dd>
        <span class="chips">${users.length ? users.map((u) => html`<a class="chip" href="/admin/clients/${u}">${u}</a>`) : html`<span class="muted">nobody yet</span>`}</span>
        <details class="more" style="margin-top:6px"><summary class="btn sm quiet">Change</summary>
          <form method="post" action="/admin/slices/${slice.id}/grants">
            <div class="picks">${clients.map((client) => html`<label class="pick"><input type="checkbox" name="client" value="${client.id}" ${users.includes(client.id) ? 'checked' : ''} />${client.id}</label>`)}</div>
            <p class="muted" style="font-size:var(--t-xs)">Clients you tick get these tools on their next call.</p>
            <button class="btn sm go">Save</button>
          </form>
        </details></dd>
      <dt>Last used</dt><dd>${ago(slice.lastUsedAt)}${slice.expiresAt ? html` <span class="faint">· token renews ${shortDate(slice.expiresAt)}</span>` : ''}</dd>
    </dl>
    <details class="more" style="margin-top:12px"><summary class="btn sm quiet">Delete this access…</summary>
      <form method="post" action="/admin/slices/${slice.id}/delete" class="inline-form"><span class="muted" style="font-size:var(--t-s)">Clients lose it at once.</span><button class="btn sm danger">Delete ${slice.name}</button></form>
    </details>
  </section>`;
}

export function AccountPage(props: AccountProps): Html {
  const { account } = props;
  const cfg =
    account.kind === 'mcp'
      ? html`<code>${account.config.url ?? ''}</code>`
      : account.kind === 'http'
        ? html`<code>${account.config.baseUrl ?? ''}</code>`
        : googleScopes(account.kind)
          ? 'Google OAuth'
          : account.kind === 'web'
            ? 'Allowed in Chrome, no login stored'
            : 'Stored encrypted';
  const levels = props.slices.map((g) => g.slice.level);
  const canAdd = (['read', 'write'] as const).filter((level) => !levels.includes(level));
  return layout(
    { title: accountTitle(account), tab: 'accounts', pending: props.pending },
    html`<a class="crumb" href="/admin/accounts">${icon('back')}Accounts</a>
      ${props.flash ? html`<div class="flash">${note('good', props.flash)}</div>` : ''}
      <div class="head">${kindIcon(account.kind)}
        <div><h1>${accountTitle(account)}</h1><div class="muted" style="font-size:var(--t-s)"><span class="mono">${account.name}</span></div></div>
      </div>
      <div class="card pad" style="margin-bottom:18px;font-size:var(--t-s)"><b>${KINDS[account.kind].label}</b> · ${cfg}</div>
      ${props.connect ? html`<div style="margin-bottom:14px">${note('info', 'Connect each access below. This is the only step that touches a password or key; it happens here, never through an agent.', 'key')}</div>` : ''}
      ${props.slices.map((g) => accessCard(g, props))}
      ${props.slices.length ? '' : html`<div class="card empty">No access yet.</div>`}
      ${account.kind !== 'secret' && account.kind !== 'web' && canAdd.length
        ? html`<details class="more" style="margin-top:6px"><summary class="btn">${icon('plus')}Add access</summary>
            <form method="post" action="${accountHref(account)}/accesses" class="card pad">
              <p class="muted" style="font-size:var(--t-s);margin-top:0">Each access signs in separately, so a read-only one gets a read-only token.</p>
              ${canAdd.map(
                (level, i) => html`<label class="choice"><input type="radio" name="level" value="${level}" ${i === 0 ? 'checked' : ''} /><b>${LEVEL[level]}</b>
                  <span class="d">${level === 'read' ? 'Look things up. Nothing can be changed or sent.' : 'Also create, change and send.'}</span></label>`,
              )}
              <button class="btn go">Add and connect</button>
            </form>
          </details>`
        : ''}
      <section class="sec" style="margin-top:22px"><h2>Recent activity</h2>${activityList(props.recent, props.sliceNames)}</section>
      <details class="more" style="margin-top:22px"><summary class="btn deny">Delete account…</summary>
        <form method="post" action="${accountHref(account)}/delete" class="inline-form">
          <span class="muted" style="font-size:var(--t-s)">Deletes ${account.name} and its ${plural(props.slices.length, 'access')}. Clients lose them at once.</span>
          <button class="btn danger">Delete ${account.name}</button>
        </form>
      </details>`,
  );
}

/* ---------- Clients ---------- */

export function ClientsPage(props: { clients: Client[]; slices: GrantedSlice[]; grants: Grant[]; accounts: Account[]; view: 'clients' | 'matrix'; pending: number; flash?: string }): Html {
  const clients = props.clients.filter((client) => !client.revokedAt);
  const has = new Set(props.grants.map((g) => `${g.clientId}|${g.sliceId}`));
  const byClient = html`${props.clients.map((client) => {
    const own = props.slices.filter((g) => has.has(`${client.id}|${g.slice.id}`));
    const accounts = props.accounts.filter((account) => own.some((g) => g.account.id === account.id));
    return html`<section class="card client">
      <div class="client-h">
        <span class="kicon">${icon('laptop')}</span>
        <div><div class="n">${client.id}</div><div class="muted" style="font-size:var(--t-xs)">${client.label || 'no description'} · ${client.revokedAt ? `revoked ${shortDate(client.revokedAt)}` : `seen ${ago(client.lastSeenAt)}`}</div></div>
        <div class="r"><span class="chip ${client.configAccess === 'propose' ? 'write' : client.configAccess === 'read' ? 'read' : ''}">${CONFIG_ACCESS[client.configAccess]}</span><a class="btn sm" href="/admin/clients/${client.id}">Open</a></div>
      </div>
      <div class="uses">
        ${accounts.map(
          (account) => html`<div class="use"><span>${accountTitle(account)}</span><span class="chips">${own.filter((g) => g.account.id === account.id).map((g) => levelChip(g.slice.level))}</span></div>`,
        )}
        ${accounts.length ? '' : html`<div class="muted" style="font-size:var(--t-s)">Nothing yet.</div>`}
      </div>
    </section>`;
  })}
  ${props.clients.length ? '' : html`<div class="card empty">No clients yet.</div>`}`;

  const matrix = html`<form method="post" action="/admin/clients/grants" id="matrix">
    <div class="card matrix-wrap"><table class="matrix">
      <thead><tr><th>Access</th>${clients.map((client) => html`<th>${client.id}</th>`)}</tr></thead>
      <tbody>
        ${props.accounts.map(
          (account) => html`<tr class="grp"><td colspan="${clients.length + 1}">${accountTitle(account)}</td></tr>
            ${props.slices
              .filter((g) => g.account.id === account.id)
              .map(
                ({ slice }) => html`<tr><td>${LEVEL[slice.level]} <span class="dot ${slice.status}" title="${slice.status}"></span> <span class="faint mono" style="font-size:11px">${slice.name}</span></td>
                  ${clients.map((client) => {
                    const pair = `${client.id}|${slice.id}`;
                    return html`<td><input type="checkbox" name="grant" value="${pair}" aria-label="${client.id} uses ${slice.name}" ${has.has(pair) ? 'checked' : ''} /></td>`;
                  })}</tr>`,
              )}`,
        )}
      </tbody>
    </table></div>
    <div class="savebar"><span id="dirty">Tick who can use what, then save.</span><div class="r"><a class="btn quiet" href="/admin/clients?view=matrix">Discard</a><button class="btn go">Save</button></div></div>
  </form>
  <script>${raw(MATRIX_SCRIPT)}</script>`;

  return layout(
    { title: 'Clients', tab: 'clients', pending: props.pending },
    html`<div class="head">
        <h1>Clients</h1>
        <div class="r"><a class="btn go" href="/admin/clients/new">${icon('plus')}New client</a></div>
        <div class="sub">A client is a machine or app with its own key. It only sees the accesses you tick.</div>
      </div>
      ${props.flash ? html`<div class="flash">${note('good', props.flash)}</div>` : ''}
      <div style="margin-bottom:14px" class="seg">
        <a href="/admin/clients" aria-pressed="${props.view === 'clients'}">By client</a>
        <a href="/admin/clients?view=matrix" aria-pressed="${props.view === 'matrix'}">Who can use what</a>
      </div>
      ${props.view === 'matrix' ? matrix : byClient}`,
  );
}

const MATRIX_SCRIPT = `
const form = document.getElementById('matrix');
const label = document.getElementById('dirty');
form.addEventListener('change', () => {
  let dirty = 0;
  form.querySelectorAll('input[type=checkbox]').forEach((box) => {
    const changed = box.checked !== box.defaultChecked;
    box.parentElement.classList.toggle('dirty', changed);
    if (changed) dirty += 1;
  });
  label.textContent = dirty ? dirty + (dirty === 1 ? ' change' : ' changes') + ' not saved' : 'Tick who can use what, then save.';
});
`;

export function NewClientPage(props: { error?: string; pending: number }): Html {
  return layout(
    { title: 'New client', tab: 'clients', pending: props.pending },
    html`<a class="crumb" href="/admin/clients">${icon('back')}Clients</a>
      <form method="post" action="/admin/clients" class="wiz card pad">
        <h2 style="font-size:var(--t-l);margin-bottom:6px">New client</h2>
        <p class="muted" style="font-size:var(--t-s);margin-top:0">One per machine or app, so you can revoke one without touching the others.</p>
        ${props.error ? html`<div style="margin-bottom:14px">${note('stop', props.error)}</div>` : ''}
        <label class="f">Name<input class="in mono" name="id" placeholder="work-laptop" required pattern="[a-z0-9\\-]{1,40}" /><span class="hint">a–z, 0–9 and dashes. Shown in activity.</span></label>
        <label class="f">Description<input class="in" name="label" placeholder="Office ThinkPad" maxlength="120" /></label>
        <label class="f">Config tools
          <select class="in" name="configAccess">
            <option value="none" selected>None: can only use what it's given</option>
            <option value="read">Read config (names, tools, who has what)</option>
            <option value="propose">Read + propose changes (you approve)</option>
          </select></label>
        <div class="wiz-foot"><div class="r"><a class="btn quiet" href="/admin/clients">Cancel</a><button class="btn go">Create</button></div></div>
      </form>`,
  );
}

export function ClientCreatedPage(props: { id: string; key: string; publicUrl: string; pending: number }): Html {
  const { id, key, publicUrl } = props;
  const snippets: Array<[string, string]> = [
    ['Claude Code', `claude mcp add --transport http latchkey ${publicUrl}/mcp \\\n  --header "Authorization: Bearer ${key}"`],
    ['Kiro (~/.kiro/settings/mcp.json)', JSON.stringify({ mcpServers: { latchkey: { url: `${publicUrl}/mcp`, headers: { Authorization: `Bearer ${key}` } } } }, null, 2)],
    ['curl (proxy)', `curl -H "Authorization: Bearer ${key}" \\\n  ${publicUrl}/proxy/<access>/<path>`],
  ];
  return layout(
    { title: `${id} is ready`, tab: 'clients', pending: props.pending },
    html`<div class="wiz card pad">
        <h2 style="font-size:var(--t-l);margin-bottom:10px">${id} is ready</h2>
        <div style="margin-bottom:12px">${note('warn', html`This key is shown <b>once</b>. Copy it now; if you lose it, revoke and make a new client.`)}</div>
        <div class="copyrow"><pre class="code" id="key">${key}</pre><button class="btn sm" data-copy="key">${icon('copy')}Copy</button></div>
        ${snippets.map(
          ([title, text], i) => html`<h3 style="font-size:var(--t-s);margin:16px 0 8px">${title}</h3>
            <div class="copyrow"><pre class="code" id="snip-${i}">${text}</pre><button class="btn sm" data-copy="snip-${i}">${icon('copy')}Copy</button></div>`,
        )}
        <p class="muted" style="font-size:var(--t-xs)">It can't use anything yet. Tick what it may use under <b>Who can use what</b>.</p>
        <div class="wiz-foot"><div class="r"><a class="btn go" href="/admin/clients?view=matrix">Choose what it can use</a></div></div>
      </div>
      ${COPY_SCRIPT}`,
  );
}

export function ClientPage(props: { client: Client; accesses: GrantedSlice[]; recent: AuditRow[]; sliceNames: Map<string, string>; signedInApps: number; pending: number; flash?: string }): Html {
  const { client } = props;
  const what = ({ slice, account }: GrantedSlice) =>
    account.kind === 'http' ? (slice.methods ?? ['GET', 'HEAD']).join(', ') : account.kind === 'web' ? plural(slice.paths?.length ?? 0, 'site') : account.kind === 'secret' ? 'raw value' : slice.tools ? plural(slice.tools.length, 'tool') : 'all tools';
  return layout(
    { title: client.id, tab: 'clients', pending: props.pending },
    html`<a class="crumb" href="/admin/clients">${icon('back')}Clients</a>
      ${props.flash ? html`<div class="flash">${note('good', props.flash)}</div>` : ''}
      <div class="head"><span class="kicon">${icon('laptop')}</span>
        <div><h1 class="mono">${client.id}</h1><div class="muted" style="font-size:var(--t-s)">${client.label || 'no description'} · seen ${ago(client.lastSeenAt)}</div></div>
      </div>
      ${client.revokedAt ? html`<div style="margin-bottom:16px">${note('stop', `Key revoked ${shortDate(client.revokedAt)}. This client can no longer call latchkey.`)}</div>` : ''}
      ${props.signedInApps > 0 && !client.revokedAt ? html`<div style="margin-bottom:16px">${note('info', `Signed in apps: ${props.signedInApps} · revoking this client signs them out`)}</div>` : ''}
      <div class="grid2">
        <div>
          <section class="sec"><h2>Can use</h2>
            <div class="card">
              ${props.accesses.map(
                (g) => html`<a class="acct" href="${accountHref(g.account)}" style="padding:10px 14px">${kindIcon(g.account.kind)}
                  <span><div class="n">${accountTitle(g.account)}</div><div class="lbl">${LEVEL[g.slice.level]} · ${what(g)}</div></span>${status(g.slice.status)}</a>`,
              )}
              ${props.accesses.length ? '' : html`<div class="empty">Nothing yet.</div>`}
            </div>
            <a class="btn" style="margin-top:10px" href="/admin/clients?view=matrix">Change</a>
          </section>
          <section class="sec"><h2>Recent activity</h2>${activityList(props.recent, props.sliceNames)}</section>
        </div>
        <div>
          <section class="sec"><h2>Config tools</h2>
            <form method="post" action="/admin/clients/${client.id}/config" class="card pad">
              ${(Object.keys(CONFIG_ACCESS) as ConfigAccess[]).map(
                (value) => html`<label class="choice" style="padding:10px 12px"><input type="radio" name="configAccess" value="${value}" ${client.configAccess === value ? 'checked' : ''} />
                  <b style="font-size:var(--t-s)">${CONFIG_ACCESS[value]}</b><span class="x">${CONFIG_HINT[value]}</span></label>`,
              )}
              <button class="btn sm go" ${client.revokedAt ? 'disabled' : ''}>Save</button>
            </form>
          </section>
          ${client.revokedAt
            ? ''
            : html`<section class="sec"><h2>Key</h2>
                <details class="more"><summary class="btn deny">Revoke key…</summary>
                  <form method="post" action="/admin/clients/${client.id}/revoke" class="inline-form">
                    <span class="muted" style="font-size:var(--t-s)">The key stops working at once; its waiting proposals are rejected.</span>
                    <button class="btn danger">Revoke ${client.id}</button>
                  </form>
                </details></section>`}
        </div>
      </div>`,
  );
}

const CONFIG_HINT: Record<ConfigAccess, string> = {
  none: 'Only its granted tools.',
  read: 'latchkey__list_config: names, kinds, tools, who has what. Never keys or tokens.',
  propose: 'Also latchkey__propose_change. Nothing applies until you approve here.',
};

/* ---------- Approvals ---------- */

export function ApprovalsPage(props: { proposals: Proposal[]; tab: 'pending' | 'decided'; pending: number; toCheck: Map<string, number> }): Html {
  return layout(
    { title: 'Approvals', tab: 'approvals', pending: props.pending },
    html`<div class="head"><h1>Approvals</h1><div class="sub">Agents can draft config changes. Nothing changes until you approve; agents never see keys or tokens.</div></div>
      <div class="seg" style="margin-bottom:14px">
        <a href="/admin/approvals" aria-pressed="${props.tab === 'pending'}">Waiting (${props.pending})</a>
        <a href="/admin/approvals?tab=decided" aria-pressed="${props.tab === 'decided'}">Decided</a>
      </div>
      <div class="card">
        ${props.proposals.map((p) => {
          const check = props.toCheck.get(p.id) ?? 0;
          return html`<a class="prop" href="/admin/approvals/${p.id}">${avatar(p.clientId)}
            <span><div class="t">${p.title}</div>
              <div class="s">${p.clientId}${p.agent ? ` · ${p.agent}` : ''} · ${plural(p.changes.length, 'change')}${check ? html` · <span style="color:var(--amber-ink)">${check} to check</span>` : ''}</div></span>
            <span class="when"><span class="pstate ${p.status}">${p.status}</span><br />${ago(p.decidedAt ?? p.createdAt)}</span></a>`;
        })}
        ${props.proposals.length
          ? ''
          : html`<div class="empty">${props.tab === 'pending' ? 'Nothing waiting. Agents propose changes with the latchkey__propose_change tool.' : 'Nothing decided yet.'}</div>`}
      </div>`,
  );
}

export interface ChangeBlock {
  change: Change;
  title: string;
  lines: DiffLine[];
}

export interface ApprovalProps {
  proposal: Proposal;
  client: Client | null;
  blocks: ChangeBlock[];
  original: ChangeBlock[] | null;
  risks: Risk[];
  hash: string;
  edit: boolean;
  reject: boolean;
  clientIds: string[];
  clientToday: GrantedSlice[];
  connectLinks: Array<{ name: string; href: string }>;
  pending: number;
}

const FIELD_ORDER = ['name', 'id', 'account', 'access', 'rename', 'client', 'kind', 'label', 'level', 'url', 'baseUrl', 'keyHeader', 'keyQuery', 'configAccess', 'tools', 'methods', 'paths', 'blockedPaths'];
const fieldRank = (key: string) => (FIELD_ORDER.includes(key) ? FIELD_ORDER.indexOf(key) : FIELD_ORDER.length);

const SELECTS: Record<string, string[]> = { level: ['read', 'write', 'custom'], configAccess: ['none', 'read'], kind: ['gmail', 'gdrive', 'mcp', 'http', 'secret', 'web'] };

function editRows(change: Change, clientIds: string[]): Html {
  const rows = Object.entries(change)
    .filter(([key]) => key !== 'op')
    .sort(([a], [b]) => fieldRank(a) - fieldRank(b));
  const input = (key: string, value: string, type: string, placeholder = '') =>
    html`<input data-key="${key}" data-type="${type}" value="${value}" placeholder="${placeholder}" aria-label="${key}" />`;
  return html`${rows.map(([key, value]) => {
    let field: Html;
    if (SELECTS[key] || key === 'client') {
      const options = key === 'client' ? [...new Set([String(value), ...clientIds])] : SELECTS[key]!;
      field = html`<select data-key="${key}" data-type="string" aria-label="${key}">${options.map((option) => html`<option ${option === value ? 'selected' : ''}>${option}</option>`)}</select>`;
    } else if (value === null || Array.isArray(value)) {
      field = input(key, (value ?? []).join(', '), 'list', 'empty = all');
    } else if (typeof value === 'object') {
      const parts = value as { add?: string[]; remove?: string[] };
      return html`<div class="add ed"><span>+</span><span>${key} added</span><span>${input(`${key}.add`, (parts.add ?? []).join(', '), 'list')}</span></div>
        <div class="del ed"><span>−</span><span>${key} removed</span><span>${input(`${key}.remove`, (parts.remove ?? []).join(', '), 'list')}</span></div>`;
    } else {
      field = input(key, String(value), 'string');
    }
    return html`<div class="add ed"><span>+</span><span>${key}</span><span>${field}</span></div>`;
  })}`;
}

export function ApprovalPage(props: ApprovalProps): Html {
  const { proposal: p } = props;
  const pending = p.status === 'pending';
  const base = `/admin/approvals/${p.id}`;
  const many = props.blocks.length > 1;
  const decided =
    p.status === 'applied'
      ? note('good', html`Approved and applied ${p.decidedAt ? `${shortDate(p.decidedAt)} ${clock(p.decidedAt)}` : ''}${p.originalChanges ? ' (edited before approval)' : ''}`)
      : note(
          'stop',
          html`${p.status === 'failed' ? 'Approved, but applying failed; nothing changed' : p.status === 'expired' ? 'Expired after 7 days' : 'Rejected'}
            ${p.decidedAt ? `${shortDate(p.decidedAt)} ${clock(p.decidedAt)}` : ''}${p.note ? ` — “${p.note}”` : ''}${p.error ? html`<br /><span class="mono" style="font-size:var(--t-xs)">${p.error}</span>` : ''}`,
          p.status === 'failed' ? 'alert' : 'x',
        );
  const decideBar = props.edit
    ? html`<div class="decide sticky"><a class="btn quiet" href="${base}">Cancel edit</a>
        <div class="r"><button class="btn go" id="approve" data-hash="${props.hash}">${icon('face')}Approve edited</button></div></div>`
    : html`<div class="decide sticky"><a class="btn quiet" href="${base}?edit=1">${icon('edit')}Edit, then approve</a>
        <div class="r"><a class="btn deny" href="${base}?reject=1#reject">${icon('x')}Reject</a><button class="btn go" id="approve" data-hash="${props.hash}">${icon('face')}Approve</button></div></div>`;
  return layout(
    { title: p.title, tab: 'approvals', pending: props.pending },
    html`<a class="crumb" href="/admin/approvals${pending ? '' : '?tab=decided'}">${icon('back')}Approvals</a>
      <div class="grid2">
        <div>
          <div class="head" style="margin-bottom:8px"><span class="pstate ${p.status}">${p.status}</span><span class="faint mono" style="font-size:var(--t-xs)">${p.id.slice(0, 8)}</span></div>
          <h1 style="font-size:var(--t-xl);font-weight:800;margin-bottom:14px">${p.title}</h1>
          <div class="who">${avatar(p.clientId)}
            <div><div class="n">${p.agent || 'Unnamed agent'}</div>
              <div class="s">via client <b class="mono">${p.clientId}</b>${props.client?.label ? ` (${props.client.label})` : ''} · ${ago(p.createdAt)}</div></div>
          </div>
          ${p.reason ? html`<div class="reason"><div class="q">WHY (the agent's words)</div>${p.reason}</div>` : ''}
          ${props.blocks.map(
            (block, i) => html`<div class="op" data-op="${i}">
              <div class="op-h">
                ${props.edit && many ? html`<label class="keep"><input type="checkbox" data-keep checked />Include</label>` : ''}
                ${block.title}${props.edit ? html` <span class="chip write">editing</span>` : ''}<span class="k">${block.change.op}</span>
              </div>
              ${props.edit ? html`<div class="diff">${editRows(block.change, props.clientIds)}</div>` : diffBlock(block.lines)}
            </div>`,
          )}
          ${pending && props.risks.length
            ? html`<div class="risks">${props.risks.map((risk) => note(risk.level, risk.text))}</div>`
            : ''}
          ${pending ? decideBar : html`<div style="margin-top:16px">${decided}</div>`}
          ${props.connectLinks.map((link) => html`<a class="btn go" style="margin:10px 8px 0 0" href="${link.href}">${icon('plug')}Connect ${link.name} now</a>`)}
          ${pending && props.reject
            ? html`<form method="post" action="${base}/reject" class="card pad" id="reject" style="margin-top:16px">
                <h2 style="font-size:var(--t-l);margin-bottom:10px">Reject this change?</h2>
                <label class="f">Note for the agent (optional)<textarea class="in" name="note" maxlength="500" placeholder="e.g. use the read access instead"></textarea>
                  <span class="hint">Returned by latchkey__proposal_status.</span></label>
                <div class="wiz-foot"><div class="r"><a class="btn quiet" href="${base}">Cancel</a><button class="btn danger">Reject</button></div></div>
              </form>`
            : ''}
          ${props.original
            ? html`<details class="more" style="margin-top:16px"><summary class="btn sm quiet">What the agent asked for</summary>
                ${props.original.map((block) => html`<div class="op"><div class="op-h">${block.title}<span class="k">${block.change.op}</span></div>${diffBlock(block.lines)}</div>`)}
              </details>`
            : ''}
        </div>
        <aside class="side">
          ${pending
            ? html`<div class="card pad"><h3>What happens on approve</h3>
            <ul class="timeline">
              <li><span class="dot ok"></span><span>You confirm with your passkey (Face ID / Touch ID).</span></li>
              <li><span class="dot ok"></span><span>${many ? `All ${props.blocks.length} changes apply together, or none do.` : 'The change is applied at once.'}</span></li>
              <li><span class="dot ok"></span><span>The agent sees the result with <code>latchkey__proposal_status</code>.</span></li>
              ${props.blocks.some((b) => b.change.op === 'account.create') ? html`<li><span class="dot reconnect"></span><span>You connect the new account here.</span></li>` : ''}
            </ul>
          </div>`
            : ''}
          <div class="card pad"><h3>${p.clientId} today</h3>
            <div class="chips">
              ${props.clientToday.map((g) => levelChip(g.slice.level, g.account.name))}
              ${props.clientToday.length ? '' : html`<span class="muted" style="font-size:var(--t-s)">Nothing yet.</span>`}
            </div>
          </div>
        </aside>
      </div>
      ${pending
        ? html`<div class="scrim" id="sheet" hidden>
              <div class="sheet" role="dialog" aria-modal="true" aria-labelledby="pk-title">
                <div class="passkey" id="pk"><div class="ring" id="pk-ring">${icon('face')}</div>
                  <h2 id="pk-title">Confirm with your passkey</h2>
                  <p class="muted" id="pk-text" style="font-size:var(--t-s);margin:0">Approving needs a fresh passkey check, even if you are logged in.</p>
                </div>
                <div class="keys" id="pk-keys"></div>
                <div class="foot"><button class="btn quiet" id="pk-close" type="button">Close</button></div>
              </div>
            </div>
            ${jsonScript('changes', p.changes)}
            ${WEBAUTHN_BUNDLE}
            <script>${raw(APPROVE_SCRIPT)}</script>
            ${COPY_SCRIPT}`
        : ''}`,
  );
}

const APPROVE_SCRIPT = `
const { startAuthentication } = SimpleWebAuthnBrowser;
const original = JSON.parse(document.getElementById('changes').textContent);
const approveButton = document.getElementById('approve');
const sheet = document.getElementById('sheet');
const title = document.getElementById('pk-title');
const text = document.getElementById('pk-text');
const keys = document.getElementById('pk-keys');
const base = location.pathname.replace(/\\/$/, '');
let applied = false;

function collect() {
  const kept = [];
  document.querySelectorAll('[data-op]').forEach((block) => {
    const keep = block.querySelector('[data-keep]');
    if (keep && !keep.checked) return;
    const change = structuredClone(original[Number(block.dataset.op)]);
    block.querySelectorAll('[data-key]').forEach((input) => {
      const [key, part] = input.dataset.key.split('.');
      const value = input.value.trim();
      if (input.dataset.type !== 'list') { change[key] = value; return; }
      const items = value.split(/[\\s,]+/).filter(Boolean);
      if (!part) { change[key] = items.length ? items : null; return; }
      change[key] = { ...(change[key] || {}) };
      if (items.length) change[key][part] = items; else delete change[key][part];
    });
    kept.push(change);
  });
  return kept;
}

async function post(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.ok === false) throw Object.assign(new Error(data.error || res.statusText), { status: res.status });
  return data;
}

function showKeys(newKeys) {
  newKeys.forEach(({ id, key }, i) => {
    const box = document.createElement('div');
    box.innerHTML = '<h3 style="font-size:var(--t-s);margin:0 0 6px"></h3><div class="copyrow"><pre class="code"></pre><button class="btn sm" data-copy="newkey-' + i + '">Copy</button></div>';
    box.querySelector('h3').textContent = 'Key for ' + id + ' (shown once)';
    box.querySelector('pre').id = 'newkey-' + i;
    box.querySelector('pre').textContent = key;
    keys.append(box);
  });
}

approveButton.addEventListener('click', async () => {
  const changes = collect();
  sheet.hidden = false;
  keys.replaceChildren();
  title.textContent = 'Confirm with your passkey';
  text.textContent = 'Approving needs a fresh passkey check, even if you are logged in.';
  if (!changes.length) { title.textContent = 'Nothing to approve'; text.textContent = 'Keep at least one step, or reject the proposal.'; return; }
  const hash = approveButton.dataset.hash;
  try {
    const optionsJSON = await post(base + '/approve/options', { changes, hash });
    const response = await startAuthentication({ optionsJSON });
    const result = await post(base + '/approve', { response, changes, hash });
    applied = true;
    document.getElementById('pk').classList.add('done');
    title.textContent = 'Approved and applied';
    text.textContent = result.newKeys.length ? 'Copy each new key now. It is not shown again.' : 'Done.';
    showKeys(result.newKeys);
    if (!result.newKeys.length) setTimeout(() => location.reload(), 600);
  } catch (error) {
    title.textContent = error.status === 409 ? 'Config changed since you opened this' : 'Not approved';
    text.textContent = error.message;
    if (error.status === 409) setTimeout(() => location.reload(), 1800);
  }
});
document.getElementById('pk-close').addEventListener('click', () => { if (applied) location.reload(); else sheet.hidden = true; });
`;

export interface ConnectProps {
  requestId: string;
  appName: string;
  redirectHost: string;
  clients: Array<{ id: string; label: string; accesses: string[] }>;
  pending: number;
}

export function ConnectPage(props: ConnectProps): Html {
  const preselect = props.clients.find((client) => client.id.includes('chatgpt'))?.id;
  return layout(
    { title: `Connect ${props.appName}`, tab: 'approvals', pending: props.pending },
    html`<div class="login card pad" style="max-width:560px">
      <h1 style="font-size:var(--t-xl);font-weight:800;margin-bottom:4px">Connect ${props.appName}</h1>
      <p class="muted" style="font-size:var(--t-s);margin:0 0 14px">wants to use latchkey as one of your clients</p>
      ${note('warn', `Everything this app reads through latchkey goes to ${props.redirectHost}. It gets exactly what the client you pick can use.`)}
      <div style="margin-top:16px">
        ${props.clients.map(
          (client) => html`<label class="choice"><input type="radio" name="client" value="${client.id}" ${client.id === preselect ? 'checked' : ''} />
            <b>${avatar(client.id)}<span class="mono">${client.id}</span></b><span class="d">${client.accesses.join(', ') || 'nothing yet'}</span>${client.label && client.label !== client.id ? html`<span class="x">${client.label}</span>` : ''}</label>`,
        )}
        ${props.clients.length ? '' : html`<div class="empty">No clients yet. Create one first, then start again from the app.</div>`}
      </div>
      <div class="wiz-foot">
        <form method="post" action="/admin/approvals/connect/${props.requestId}/deny" class="inline"><button class="btn deny">${icon('x')}Deny</button></form>
        <div class="r"><button class="btn go" id="approve" type="button">${icon('face')}Approve with passkey</button></div>
      </div>
      <p id="connect-status" class="muted" style="font-size:var(--t-s)"></p>
    </div>
    ${WEBAUTHN_BUNDLE}
    <script>${raw(CONNECT_SCRIPT)}</script>`,
  );
}

const CONNECT_SCRIPT = `
const { startAuthentication } = SimpleWebAuthnBrowser;
const base = location.pathname.replace(/\\/$/, '');
document.getElementById('approve').addEventListener('click', async () => {
  const picked = document.querySelector('input[name=client]:checked');
  const status = document.getElementById('connect-status');
  if (!picked) { status.textContent = 'Pick a client first.'; return; }
  const post = async (path, body) => {
    const res = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) throw new Error(data.error || res.statusText);
    return data;
  };
  try {
    const optionsJSON = await post(base + '/options', { clientId: picked.value });
    const response = await startAuthentication({ optionsJSON });
    const { redirect } = await post(base + '/approve', { clientId: picked.value, response });
    status.textContent = 'Approved. Returning to the app…';
    location.href = redirect;
  } catch (error) {
    status.textContent = error.message;
  }
});`;

/* ---------- Activity ---------- */

export interface ActivityFilter {
  q: string;
  client: string;
  door: string;
  ok: string;
}

export function ActivityPage(props: { rows: AuditRow[]; sliceNames: Map<string, string>; clients: Client[]; filter: ActivityFilter; pending: number }): Html {
  const { filter } = props;
  const days = [...new Set(props.rows.map((row) => dayLabel(row.at)))];
  const select = (name: keyof ActivityFilter, options: Array<[string, string]>, all: string) =>
    html`<select class="in" name="${name}" aria-label="${all}"><option value="">${all}</option>${options.map(([value, label]) => html`<option value="${value}" ${filter[name] === value ? 'selected' : ''}>${label}</option>`)}</select>`;
  return layout(
    { title: 'Activity', tab: 'activity', pending: props.pending },
    html`<div class="head"><h1>Activity</h1><div class="sub">Every call, checkout and admin change. Tool output and email bodies are never stored.</div></div>
      <form class="filters" method="get" action="/admin/activity">
        <input class="in search" name="q" placeholder="Search tool, access, detail…" value="${filter.q}" />
        ${select('client', props.clients.map((client) => [client.id, client.id]), 'All clients')}
        ${select('door', [['mcp', 'MCP tools'], ['proxy', 'API proxy'], ['secret', 'Secret checkouts'], ['admin', 'Admin & approvals']], 'All kinds')}
        ${select('ok', [['true', 'Succeeded'], ['false', 'Failed']], 'Any result')}
        <button class="btn">Filter</button>
      </form>
      <div class="card" style="padding:0 12px 6px">
        ${days.map(
          (day) => html`<div class="day">${day}</div><ul class="list">${props.rows.filter((row) => dayLabel(row.at) === day).map((row) => activityRow(row, props.sliceNames))}</ul>`,
        )}
        ${props.rows.length ? '' : html`<div class="empty">Nothing matches.</div>`}
      </div>`,
  );
}
