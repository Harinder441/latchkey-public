# latchkey

Personal access broker: holds logins, hands out scoped access to agents and machines over MCP, an API proxy and a
secret door. **Read `ARCHITECTURE.md` first and follow it.** A change that doesn't fit it updates it in the same commit.

- TypeScript (ESM, Node 22), Hono on Vercel, Postgres via postgres.js, vitest + PGlite.
- `npm test` must stay under 10 s with no network. Inject `fetch`; test through `app.request()`.
- All SQL lives in `src/db.ts`. All allow/deny decisions live in `src/access.ts`.
- Never log or return a stored credential, an email body, or a client key (except the one-time key on client creation).
- Run before you push: `npm run check` (tsc) and `npm test`.
- Deploy: `npm run deploy` (committed HEAD, from a copy without `.git`); migrations: `npm run migrate`.
- `npm run scan` (leak scan) is local only: never upload, print or store a full secret; test fixtures build key-shaped strings at runtime.
