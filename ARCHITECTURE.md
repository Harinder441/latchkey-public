# latchkey — architecture

latchkey holds its owner's logins (several Gmail accounts, Notion, Linear, API keys…) in one place and hands out
**scoped** access to their agents and machines. One deploy = one owner. Agents never see a real token. It also holds which web sites a
machine's Chrome may open (kind `web`, §2b).

Read this before changing anything. If a change doesn't fit this document, change the document first (in the same PR).

## 1. Four nouns

| Noun | What it is | Example |
|---|---|---|
| **Account** | One real identity at a vendor. A grouping label + vendor config (MCP URL, API base URL). | `gmail-work` = you@company.test |
| **Access** (code: `slice`) | An account narrowed to a scope. Holds its **own credential** (so a read access can have a read-only OAuth grant) plus allowlists, and a **level**: `read`, `write`, `secret` or `custom` (hand-edited allowlist; always `custom` on `web`). | `gmail_work_read` (level read, scope `gmail.readonly`, tools: search, read) |
| **Client** | Who calls latchkey. Has one secret key and a `config_access` (`none` / `read` / `propose`) for the config door. | `laptop`, `home-server`, `chatgpt-web` |
| **Grant** | Client → slice ("can use" in the UI). No grant, no access. | `home-server → gmail_work_read` |

The UI and the config tools say **Access**; code, tables and tool names keep `slice`. The name `latchkey` (and any
`latchkey__*`) is reserved for slices, so `<slice>__<tool>` never shadows the config tools.

`level` makes "read only" a fact: creating an access or changing its level sets defaults (gmail read = `gmail.readonly`
+ search, read; gmail write = `gmail.modify`, all tools; gdrive read = `drive.readonly` + search, list_folder, read, list_sheets, read_sheet;
gdrive write = `drive.readonly` + `documents` + `spreadsheets`, all tools; http read = GET, HEAD; http write = all methods; mcp read = tools
with `readOnlyHint`, applied on the first tool refresh when the list is still unknown). A secret account has exactly one
access, level `secret`.

Every request answers one question in one place (`src/access.ts`): *may this client use this slice for this tool / method + path?*

## 2. Doors (how clients get in)

| Door | Route | Used by | Does |
|---|---|---|---|
| **MCP** | `POST /mcp` | agents (Claude, Kiro, any MCP client) | One MCP server per client. Tool list = tools of every granted slice, named `<slice>__<tool>`, description prefixed with the account label (e.g. the mailbox address). Calls are dispatched to the slice's connector. Auth: a client key, or an OAuth access token issued to a client (§2a). `/proxy` and `/secret` take client keys only. |
| **Proxy** | `ANY /proxy/<slice>/<path>` | scripts, CLIs, curl | Adds the slice's real API key / bearer and forwards to the account's base URL. Method + path must match the slice allowlist (read slices: GET only). |
| **Secret** | `GET /secret/<slice>` | trusted machines, last resort | Returns the raw secret (DB URI, SSH key). Only for slices of kind `secret`. Every checkout is audited. |
| **Browser** | `GET /browser-policy` | the root sync job on a machine running Chrome | Chrome managed-policy JSON compiled from the client's granted `web` accesses (§2b). |
| **Config** | `POST /mcp`, tools `latchkey__*` | agents with `config_access` ≠ `none` | `latchkey__list_config` (read), `latchkey__propose_change` (propose), `latchkey__proposal_status` (read, own proposals only). Agents read config and **propose** changes; nothing is applied until the owner approves in the admin (§4). |

All doors authenticate the client the same way: `Authorization: Bearer lk_<clientId>_<secret>` (`/mcp` also takes an OAuth access token, §2a). The DB stores only
`sha256(secret)`. One request = one DB round trip to load client + grants + slices (`db.loadClientAccess`).

- MCP: stateless (no session), JSON responses, `POST` only. Slices with no credential are left out of `tools/list`. A
  call is allowed only for a tool that `tools/list` would show; `<slice>__<tool>` resolves to the longest granted slice
  name. Upstream errors come back as `isError` results; the audit `detail` holds our own error text, never tool output.
- Config (`src/doors/config.ts`): listed in `tools/list` only when `access.canUseConfig(client, need)` allows, dispatched
  before `splitToolName`. `list_config` reads a snapshot that never selects `credential_enc` or `key_hash` and returns
  names, levels, status, tool names + readOnly, methods/paths and who can use what — never credentials, key hashes,
  token expiry, `last_error` or tool descriptions/schemas. One audit row per call; detail = proposal id or
  `refused: <field path>`, never the refused value.
- Proxy: `slices.paths` entries match a path and everything under it (`/v1/users` → `/v1/users/42`); a trailing `*` is a
  raw prefix. Paths with `.`/`..` segments are refused. Response `set-cookie`, `content-encoding` and `content-length`
  are dropped (fetch already decoded the body).

## 2a. Client sign-in (OAuth)

For MCP clients that only speak OAuth (ChatGPT web, claude.ai custom connectors), latchkey is its own OAuth 2.1
authorization server for `/mcp` (`src/oauth/clients.ts`, routes in `src/oauth/client-routes.ts`). A sign-in is a latchkey **client**: the token's subject is a client id, so
grants, revoke, audit and the matrix work unchanged.

- Routes: `/.well-known/oauth-protected-resource[/mcp]`, `/.well-known/oauth-authorization-server[/mcp/oauth]`,
  `/mcp/oauth/register`, `/mcp/oauth/authorize`, `/mcp/oauth/token`. Issuer `${PUBLIC_URL}/mcp/oauth`, resource
  `${PUBLIC_URL}/mcp`, scope `latchkey`. A 401 on `/mcp` sends `WWW-Authenticate: Bearer resource_metadata="…", scope="latchkey"`.
- Dynamic Client Registration only (open, max 10 per hour); a registered app (kind `app`, id `lkapp_…`) expires
  after 30 days without a token issued. No CIMD in v1. Authorization code + PKCE S256 only, public clients (`none`).
- A sign-in maps to an **existing** client: the consent page `/admin/approvals/connect/:requestId` lists non-revoked
  clients with what each can use; the owner picks one. Approve needs a fresh passkey assertion (`userVerification:
  required`) bound to the request id and the chosen client id; Deny needs only the session. Audit `client.oauth.connect`.
- Revoke = revoke the client: access tokens die on the next call (`loadClientAccess` sees `revoked_at`), refresh fails.
  The client page shows "Signed in apps: N" (live refresh tokens).
- Access token = HS256 JWT, 1 h, audience `${PUBLIC_URL}/mcp`, key = HKDF-SHA256 of `MASTER_KEY` with info
  `latchkey-client-oauth` (no new env var). Verified locally, so `/mcp` auth stays one DB round trip. Refresh token =
  opaque, rotating, 30 d, stored as its sha256. TTLs: request 10 min, code 60 s.
- Table `client_oauth` (kind `app` / `request` / `code` / `refresh`, key, data jsonb, expires_at); take = delete-returning.
- `/mcp/oauth/authorize` answers with a same-site page (meta refresh) instead of a 302: the `SameSite=Strict` session
  cookie is left off a navigation started on chatgpt.com. If a browser still drops it, login keeps `?next=` and returns
  to the consent page.

## 2b. Web sites and the browser door

A site Chrome may open is an **account of kind `web`** (label = the site) with one access: `slices.paths` = the sites,
`slices.blocked_paths` = pages blocked on them. No credential; a web access lands `ok`, never "Needs you". The machine's
Chrome is a client (e.g. `server-chrome`) with a grant per site, so proposals, passkey approval, audit and
revoke work unchanged.

- A site entry is `host[/path]`, no scheme, lowercase: an exact host (`www.amazon.in`), optionally with a path prefix
  (`admin.shopify.com/store/x`); `*.example.com` = the host and every subdomain. No other wildcards. A blocked page is a
  `/path` prefix.
- `access.browserPolicy` compiles: `URLBlocklist` = `*` + blocked pages, `URLAllowlist` = sites + fixed browser pages
  (`chrome://policy`, `chrome://version`, `about:blank`, the Claude extension), plus fixed hardening keys (sign-in, sync,
  password manager, card/address autofill, payment-method query, incognito, guest, add person and remote debugging off;
  every extension blocked except the Claude extension, which is allowed, not force-installed: a force-installed extension
  made Chrome 156 hang every page load).
- **Chrome ranks filters**: an exact host (`.host`) beats a subdomain filter, then the longer host, then the longer path;
  allow wins a tie. So a block only wins when written in the host form of the allow it should beat. latchkey writes
  every blocked page under every allowed entry it covers (same host, or a subdomain when the blocking access has
  `*.host`), across all of the client's web accesses. Exact hosts compile to `.host`, `*.host` to `host`.
- The door takes client keys only. The body is deterministic JSON with an `ETag` (sha256); `If-None-Match` → 304 and no
  audit row, so the per-minute sync job writes audit rows only when the policy it gets changes.
- The machine side (outside this repo, you write it): a root systemd timer reads the client key
  from `/etc/latchkey/agent-chrome.key`, validates the JSON and writes `/etc/opt/chrome/policies/managed/10-agent.json`
  atomically, keeping the last good file on any failure.

## 3. Connectors (what sits behind a slice)

`account.kind` decides the connector. The only interface in the codebase (`src/types.ts`):

```ts
interface Connector {
  listTools(ctx: SliceCtx): Promise<Tool[]>;
  callTool(ctx: SliceCtx, name: string, args: Record<string, unknown>): Promise<CallToolResult>;
}
```

| kind | Connector | Credential on the slice | Doors |
|---|---|---|---|
| `mcp` | `connectors/mcp-upstream.ts` — MCP client to the vendor's remote MCP server (streamable HTTP) | none (public servers), static bearer **or** OAuth tokens (MCP auth spec: discovery + dynamic client registration + PKCE, via `@modelcontextprotocol/sdk/client/auth`) | MCP |
| `gmail` | `connectors/gmail.ts` — our own tools on the Gmail REST API | Google OAuth tokens; read slice asks only `gmail.readonly` | MCP |
| `gdrive` | `connectors/gdrive.ts` — our own tools on Drive v3 (search, list, read via export), Docs v1 (create, append, replace) and Sheets v4 (list, read every tab, update or append rows, create) | Google OAuth tokens; read slice asks only `drive.readonly` (enough for Sheets reads), write adds `documents` and `spreadsheets`. No Drive write scope, so Google itself refuses trash, share and move | MCP |
| `http` | none (no tools) | API key + how to send it (header name / bearer / query param) | Proxy |
| `secret` | none | the raw secret | Secret |
| `web` | none (no tools) | none: sites + blocked pages on the slice | Browser |

Read-only is enforced twice: (1) vendor scope on the slice's own grant where the vendor supports it, (2) the slice's tool
allowlist (`slices.tools`, `null` = all). For Google kinds the connect callback runs `googleGrantProblem`: a read slice
discards a token carrying any Google write scope, and any slice discards a token missing a requested scope (granular consent). For MCP upstreams, the admin UI offers "read-only preset" = tools whose
`annotations.readOnlyHint` is true.

**Speed:** upstream tool lists are cached on the slice (`slices.tools_cache`, refreshed on connect and by a "refresh"
button), so `tools/list` never calls a vendor. Access tokens are refreshed only when within 60 s of expiry.

## 4. Admin (the owner only)

- Server-rendered HTML pages with `hono/html` templates (escape by default) + plain `<form method="post">`. Not JSX:
  Vercel's Node builder doesn't trace `.tsx` imports. Browser JS is limited to the passkey ceremonies
  (`@simplewebauthn/browser`, the version-pinned UMD bundle from jsDelivr with an SRI `integrity` hash, incl. the
  approval step-up), copy buttons and the grants matrix "unsaved" bar; every form works without it.
- Login = passkey only. The very first passkey can be registered only with `ADMIN_SETUP_TOKEN` (env). Session = signed
  HttpOnly cookie (`SameSite=Strict`, 12 h). POSTs also check `Origin`.
- Pages: Home (what needs the owner), Accounts (+ add wizard, account detail with its accesses; a `web` access shows and edits its sites and blocked pages, and the wizard doesn't offer `web`: sites come through proposals), Clients (+ "who can
  use what" matrix; create shows the key **once**; revoke), Approvals, Activity (the audit log).
- **Proposals** (`src/proposals.ts`, table `proposals`). A proposal = `title`, `reason`, self-reported `agent` (display
  text only; the trusted proposer is `client_id` from the key) and up to 20 `changes` (ops `account.*`, `access.*`,
  `client.*`, `grant.add/remove`; strict schema, later changes may use names created by earlier ones; `account.update` / `access.update` take `rename`, and a renamed
  object can't be used again under its new name in the same proposal). Max 10 pending per
  client. Never proposable: credentials, Connect/OAuth, passkeys, the audit log, other proposals, raising a client to
  `propose`. A secret guard refuses secret-looking field names and values (known token prefixes, PEM, JWT, URL user
  info, long high-entropy runs) in every string, incl. title and reason. States: `pending → applied | failed | rejected`,
  `pending → expired` after 7 days (set lazily when listed). No stored `approved` state: approve = a fresh passkey
  assertion (`userVerification: required`, challenge bound to the proposal id, the final changes and the config hash,
  2 min, single use) and then `applyChanges` in **one `db.transaction`** (all or nothing). The approval page embeds
  `configHash` (sha256 over every object the changes touch); a mismatch on approve applies nothing. The owner may edit
  fields or drop steps first (`original_changes` keeps what the agent asked for). New client keys come back only to the
  approving page; new accounts land disconnected and show under "Needs you". Revoking a client rejects its pending
  proposals.
- OAuth connect flows (`src/oauth/`): Google (Gmail, Drive) and MCP-spec OAuth, both through the MCP SDK's
  `startAuthorization` / `exchangeAuthorization` / `refreshAuthorization` (Google = fixed metadata + env client).
  State + PKCE verifier live in `oauth_states`. `/oauth/callback` has no session check (SameSite=Strict cookies don't
  ride the provider's cross-site redirect); the one-time state is the guard.

## 5. Data and secrets

- Any Postgres (Supabase, Neon, your own), reached **only server-side** with `postgres` (postgres.js). RLS is on for
  every table with no policies, so a Supabase anon/REST API sees nothing. No Supabase Auth, no supabase-js.
- `src/db.ts` holds **all** SQL, as plain functions taking a `Db` (`{ query(text, params), transaction(fn) }`). Prod:
  postgres.js (`sql.begin`). Tests: PGlite (in-process Postgres, `pg.transaction`) running the same migrations. That one
  seam is the only reason `Db` exists. Inside a transaction, `tx.transaction(fn)` just runs `fn(tx)`.
- Credentials are JSON encrypted with AES-256-GCM (`src/crypto.ts`) under `MASTER_KEY` (env, 32 bytes base64). The DB
  alone can't decrypt anything. Losing `MASTER_KEY` = reconnect every slice, nothing else.
- Audit: every door call and every admin change writes one `audit` row (client, slice, door, action, ok, detail). Never
  log tokens, args of `secret` checkouts, or email bodies.

## 6. Deploy

- Vercel (Hobby) runs `api/index.ts` → `src/app.ts` (Hono) as one Node function. Set the
  function region next to your database in the Vercel project settings. `vercel.json` sets `framework: null` (the Hono
  preset would bypass `api/`). Deploys come from `npm run deploy` (`npx vercel deploy --prod` on a copy of committed HEAD).
- Database: its own Postgres database, or its own schema in a shared one, reached as a role that owns only that schema
  (`search_path` = it, no grants on other schemas; on Supabase also hidden from anon/authenticated and PostgREST).
- Migrations: `supabase/migrations/*.sql`, unqualified (tests run them in PGlite's `public`), applied in order with
  `npm run migrate` (records them in `schema_migrations`). Not `supabase db push`: a shared project has its own history.
- Env: see `.env.example`. Secrets live in Vercel env; keep a copy of `MASTER_KEY` in your password manager.
- V1 is online only. A later "local mode" (a small agent on each machine that serves `/mcp` from a synced, encrypted
  copy) can reuse `access.ts` + connectors unchanged — don't add anything for it now.

## 7. File map

```
api/index.ts              Vercel entry: export the Hono app
src/app.ts                route table: mounts admin, doors, oauth; createApp(deps) — deps = { db, env, fetch }
src/dev.ts                local server (npm run dev)
src/env.ts                reads env once; throws on missing
src/types.ts              row types + Connector interface
src/db.ts                 every SQL query
src/crypto.ts             encrypt/decrypt, key hashing, ids
src/access.ts             the one policy: client may use slice/tool/method+path/config tools? + Chrome policy compile
src/proposals.ts          validate (schema + secret guard), describe, risks, configHash, applyChanges, publicConfig
src/doors/mcp.ts          /mcp
src/doors/config.ts       latchkey__* config tools on /mcp
src/doors/proxy.ts        /proxy/:slice/*
src/doors/secret.ts       /secret/:slice
src/doors/browser.ts      /browser-policy
src/connectors/index.ts   kind → connector
src/connectors/mcp-upstream.ts
src/connectors/gmail.ts
src/connectors/gdrive.ts
src/oauth/google.ts       Google OAuth server + Gmail and Drive scopes
src/oauth/mcp-oauth.ts    MCP-spec discovery + dynamic client registration
src/oauth/tokens.ts       freshCredential(deps, granted): decrypt, refresh if needed, save, return
src/oauth/routes.ts       /oauth/:kind/start and /oauth/callback
src/oauth/clients.ts      OAuth server for MCP clients (DCR, PKCE, JWT access, rotating refresh)
src/oauth/client-routes.ts /.well-known/* and /mcp/oauth/register|authorize|token
src/admin/auth.ts         passkey register/login, session cookie
src/admin/ui.ts           CSS, layout, small HTML helpers
src/admin/pages.ts        HTML
src/admin/routes.ts       admin routes
src/scan.ts               leak scan: key patterns, base64/URL decoding, masking (local only, never imported by the app)
scripts/scan.ts           npm run scan: walks transcripts, prints masked hits
supabase/migrations/      SQL
test/helpers.ts           PGlite db + fake fetch + seed
test/*.test.ts
```

## 8. Rules

- **No abstraction without a second user.** Plain functions, one file per concern. The `Connector` interface and the
  `Db` seam are the only two.
- **Fast tests.** `npm test` (all files) must finish in **under 10 s**; any single test file under 1 s after PGlite boot.
  No network: inject `fetch` (every connector takes `fetch` from its ctx). No sleeps, no real timers, no Playwright in
  `npm test`. Test through the Hono app with `app.request()` — no server, no port.
- Names carry meaning; comments only for a hidden constraint, one line.
- Never print, log or return a stored credential except through the Secret door.
