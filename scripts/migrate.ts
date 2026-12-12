import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import postgres from 'postgres';

const dir = join(import.meta.dirname, '../supabase/migrations');
const url = process.env.DATABASE_URL;
if (!url) throw new Error('DATABASE_URL is not set');
const sql = postgres(url, { prepare: false, max: 1, onnotice: () => {} });

await sql`create table if not exists schema_migrations (name text primary key, applied_at timestamptz not null default now())`;
const applied = new Set((await sql`select name from schema_migrations`).map((row) => row.name as string));
for (const name of readdirSync(dir).filter((file) => file.endsWith('.sql')).sort()) {
  if (applied.has(name)) continue;
  await sql.begin(async (tx) => {
    await tx.unsafe(readFileSync(join(dir, name), 'utf8'));
    await tx`insert into schema_migrations (name) values (${name})`;
  });
  console.log(`applied ${name}`);
}
console.log('migrations up to date');
await sql.end();
