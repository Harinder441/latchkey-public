# latchkey

A personal access broker you deploy for yourself. It holds your logins (Gmail accounts, Google Drive, Notion, Linear,
API keys, raw secrets) and hands out **scoped** access to your agents and machines: one MCP endpoint per client, an
API proxy, a secret door and the list of sites a machine's Chrome may open. Agents never see a real token, and every
config change an agent asks for waits for your passkey.

It also ships a **leak scan**: a local command that finds the secrets your agents already printed into their
transcripts.

Design: [ARCHITECTURE.md](ARCHITECTURE.md) · what it protects and what it doesn't: [THREAT-MODEL.md](THREAT-MODEL.md).

One deploy = one owner. There is no hosted version and no public demo: run your own.

## Deploy your own (Vercel + any Postgres)

You need Node 22, a Vercel account and a Postgres database (Supabase, Neon or your own; the free tiers are enough).

1. **Clone and install.**
   ```sh
   git clone https://github.com/Harinder441/latchkey-public.git latchkey && cd latchkey
   npm install && npm run check && npm test
   ```
2. **Database.** Create an empty database (or a schema with its own role, see ARCHITECTURE §6), then apply the
   migrations:
   ```sh
   DATABASE_URL='postgresql://…' npm run migrate
   ```
   Use a connection string with `sslmode=require`. On Supabase, use the pooler URL.
3. **Vercel project.** `npx vercel link` (creates `.vercel/`, which is git-ignored), then add the env vars for
   Production. Generate the three secrets locally and paste them in when asked:
   ```sh
   openssl rand -base64 32   # MASTER_KEY: encrypts every stored credential; keep a copy in your password manager
   openssl rand -base64 32   # SESSION_SECRET
   openssl rand -hex 24      # ADMIN_SETUP_TOKEN: registers your first passkey, then stops working
   npx vercel env add DATABASE_URL production
   npx vercel env add MASTER_KEY production
   npx vercel env add SESSION_SECRET production
   npx vercel env add ADMIN_SETUP_TOKEN production
   npx vercel env add PUBLIC_URL production   # the production domain Vercel shows for the project, no trailing slash
   ```
   In the project settings, set the function region next to your database.
4. **Deploy.** `npm run deploy` deploys committed `HEAD` (from a copy without `.git`). Below, `<your-project>.vercel.app`
   stands for your `PUBLIC_URL` host: use exactly that domain, since passkeys and the OAuth redirect are bound to it.
   If the domain Vercel gives you differs from what you set, fix `PUBLIC_URL` and deploy again before step 5.
5. **Register your passkey.** Open `https://<your-project>.vercel.app/admin/setup?token=<ADMIN_SETUP_TOKEN>` and press
   **Create passkey**. The token only works while no passkey exists. Add more devices later with **Add passkey**.
   Passkeys are bound to the `PUBLIC_URL` host: changing the domain means registering again.

Losing `MASTER_KEY` = reconnect every account. Nothing else is lost.

## Connect your own Google OAuth app (Gmail, Drive)

latchkey never ships an OAuth client: you create your own, so only you can use it.

1. Google Cloud console → APIs & Services → enable the **Gmail API**, **Google Drive API**, **Google Docs API** and
   **Google Sheets API**.
2. OAuth consent screen: External; add your Gmail addresses as test users; scopes `gmail.readonly`, `gmail.modify`,
   `drive.readonly`, `documents` and `spreadsheets` (not `drive`: latchkey never needs Drive write). Then **Publish to
   Production**: in "Testing" Google expires refresh tokens after 7 days. Unverified is fine for your own accounts (you
   click through "Google hasn't verified this app" → Advanced on each connect). On a write connect, tick every box:
   latchkey refuses a token that is missing a requested scope.
3. Credentials → Create OAuth client ID → **Web application**, authorised redirect URI
   `https://<your-project>.vercel.app/oauth/callback`.
4. Add the two env vars and redeploy:
   ```sh
   npx vercel env add GOOGLE_CLIENT_ID production
   npx vercel env add GOOGLE_CLIENT_SECRET production
   npm run deploy
   ```

## Connect accounts

Admin → Accounts → new account (kind `gmail`, `gdrive`, `mcp` + URL, `http` + base URL, or `secret`) → add an access →
on the access page press **Connect** (Google read-only / read+send / Drive read+Docs edit, MCP OAuth or bearer, API
key, secret).

## Connect an agent

Admin → Clients → create a client (e.g. `laptop`). Its key `lk_laptop_…` is shown **once**, with snippets:

```sh
claude mcp add --transport http latchkey https://<your-project>.vercel.app/mcp --header "Authorization: Bearer lk_laptop_…"
curl -H "Authorization: Bearer lk_laptop_…" https://<your-project>.vercel.app/proxy/<access>/<path>
curl -H "Authorization: Bearer lk_laptop_…" https://<your-project>.vercel.app/secret/<access>
```

Then Clients → "who can use what" → tick which accesses that client may use.

### ChatGPT and other OAuth-only MCP clients

1. Create a client (e.g. `chatgpt-web`) and give it read accesses only. Its one-time key isn't needed.
2. ChatGPT → Settings → Apps & Connectors → Advanced → turn **Developer mode** on → Create.
3. URL `https://<your-project>.vercel.app/mcp`, Authentication **OAuth** → Create → sign in.
4. latchkey opens "Connect": pick `chatgpt-web` → **Approve with passkey**. ChatGPT gets exactly what that client can
   use. Revoking the client signs it out.

### Chrome site list (optional)

A site is an account of kind `web`; its access lists the sites (`amazon.in`, `*.example.com` for every subdomain) and
the pages blocked on them (`/checkout`). A machine's Chrome is a client with a grant per site.
`GET /browser-policy` with that client's key returns Chrome managed-policy JSON; a root job you write on that machine
saves it to Chrome's managed policy folder (ARCHITECTURE §2b). Agents add sites by proposal; you approve with your
passkey.

## Leak scan

Finds secrets your agents already printed into their transcripts. Runs on your machine only; nothing is uploaded and a
full secret is never printed or stored.

```sh
npm run scan                          # ~/.claude/projects/**/*.jsonl (or $CLAUDE_CONFIG_DIR/projects)
npm run scan -- path/to/dir file.jsonl
npm run scan -- --summary             # counts per provider only, no file names
```

It decodes base64 (also wrapped at 76 columns) and URL-encoded blobs, matches key shapes per provider plus
`*_API_KEY=` / `*_SECRET=` / `*_PASSWORD=`-style assignments (`src/scan.ts`, `PATTERNS`), skips documented examples,
placeholders and `$VAR` references, and prints `file:line  provider  encoding  masked` (at most the first 4 and last 2
characters) and how many distinct keys were found. Exit code 1 when anything is found, 2 when a path doesn't exist.

### Rotate a leaked key

Rotate first, then put the new key behind latchkey (an `http` or `secret` access) so the agent never sees it again.

| Provider | Where |
|---|---|
| Anthropic | console.anthropic.com → Settings → API keys → delete, create new |
| OpenAI | platform.openai.com → API keys → revoke |
| GitHub | github.com/settings/tokens → delete; new fine-grained token |
| AWS | IAM → Users → Security credentials → deactivate, then delete the access key |
| Google API key / OAuth | Cloud console → APIs & Services → Credentials → regenerate key or reset client secret; revoke tokens at myaccount.google.com/permissions |
| Slack | api.slack.com/apps → the app → regenerate token or webhook |
| Database URL | change the role's password, update every `DATABASE_URL` |
| latchkey client key | Admin → Clients → revoke, create a new client |
| Other | the provider's API key page: revoke, create, replace everywhere |

## Local dev

```sh
npm install
cp .env.example .env   # fill in; PUBLIC_URL=http://localhost:8787 for passkeys on localhost
set -a; . ./.env; set +a; npm run dev
npm run check && npm test   # tsc + vitest (PGlite, no network)
```

Tests use synthetic data only: made-up accounts, `.test` domains, and obviously fake key-shaped strings (the leak-scan
tests build theirs at runtime).

## License

MIT, see [LICENSE](LICENSE).
