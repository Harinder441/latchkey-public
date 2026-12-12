create table accounts (
  id uuid primary key default gen_random_uuid(),
  name text not null unique check (name ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
  kind text not null check (kind in ('mcp', 'gmail', 'http', 'secret')),
  label text not null default '',
  config jsonb not null default '{}',
  created_at timestamptz not null default now()
);

create table slices (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references accounts(id) on delete cascade,
  name text not null unique check (name ~ '^[a-z0-9][a-z0-9_]{0,39}$'),
  scope text not null default '',
  tools text[],
  methods text[],
  paths text[],
  credential_enc text,
  tools_cache jsonb,
  status text not null default 'disconnected' check (status in ('disconnected', 'ok', 'reconnect', 'error')),
  last_error text,
  expires_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz not null default now()
);

create table clients (
  id text primary key check (id ~ '^[a-z0-9-]{1,40}$'),
  label text not null default '',
  key_hash text not null,
  revoked_at timestamptz,
  last_seen_at timestamptz,
  created_at timestamptz not null default now()
);

create table grants (
  client_id text not null references clients(id) on delete cascade,
  slice_id uuid not null references slices(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (client_id, slice_id)
);

create table audit (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  client_id text,
  slice_id uuid,
  door text not null check (door in ('mcp', 'proxy', 'secret', 'admin')),
  action text not null,
  ok boolean not null,
  detail text
);
create index audit_at on audit (at desc);

create table passkeys (
  id text primary key,
  public_key text not null,
  counter bigint not null default 0,
  transports text[],
  created_at timestamptz not null default now()
);

create table oauth_states (
  state text primary key,
  slice_id uuid not null references slices(id) on delete cascade,
  verifier text not null,
  extra jsonb not null default '{}',
  created_at timestamptz not null default now()
);

alter table accounts enable row level security;
alter table slices enable row level security;
alter table clients enable row level security;
alter table grants enable row level security;
alter table audit enable row level security;
alter table passkeys enable row level security;
alter table oauth_states enable row level security;
