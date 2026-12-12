# latchkey — threat model

Short version of what latchkey protects, against whom, and what it does not. Details: [ARCHITECTURE.md](ARCHITECTURE.md).

## What it protects

Your real credentials (OAuth tokens, API keys, raw secrets) from the agents and machines that use them. An agent gets
a client key that works only for the accesses you granted it, at the level you set (read, write, secret).

## Who it assumes might misbehave

| Who | What latchkey does |
|---|---|
| An agent that leaks its context (prints, logs, a prompt injection) | It only ever held a client key. Revoke that one client; your real tokens never left latchkey. |
| An agent that tries more than it was given | Every call is checked in one place (`src/access.ts`): client → granted access → tool / method + path. Read accesses also carry read-only vendor scopes where the vendor has them (Gmail, Drive). |
| An agent that wants more access | It can only **propose** a change. Nothing applies until you approve with a fresh passkey assertion bound to that exact change set; you see what it asked for and can edit or drop steps. Credentials, passkeys, OAuth connects and the audit log can never be proposed. |
| Someone with a copy of the database | Credentials are encrypted with AES-256-GCM under `MASTER_KEY`, which lives only in the deploy's env. Client keys are stored as SHA-256 hashes. |
| Someone on the internet | The admin needs your passkey. The first passkey needs the one-time `ADMIN_SETUP_TOKEN` and only while none exists. Session cookies are HttpOnly, `SameSite=Strict`, 12 h; POSTs check `Origin`. |
| An OAuth-only client (ChatGPT, claude.ai) | It signs in through latchkey's own OAuth server and is mapped to a client you pick, with a passkey approval. Revoking the client kills its tokens on the next call. |

## What it does not protect

- **The Secret door hands out raw values.** Use it only for trusted machines; every checkout is audited.
- **Whatever an agent reads through an access.** If an agent may read your mail, it can repeat what it read.
- **A compromised deploy.** Whoever controls your Vercel project, its env vars or your passkey device controls
  latchkey. Protect those accounts with strong 2FA.
- **Secrets already printed.** Run `npm run scan` to find them, rotate them, then move them behind latchkey.
- **Availability.** latchkey is online only; if your deploy or database is down, agents lose access.

## Your part

- Keep `MASTER_KEY` in a password manager (lose it = reconnect every account; leak it with a DB copy = credentials exposed).
- Use your own Google OAuth app, published to Production, and only the scopes listed in the README.
- Grant the smallest access that works; prefer read accesses; revoke clients you no longer use.
- Read the Activity page now and then: every door call and admin change writes one audit row.
