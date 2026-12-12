create table client_oauth (
  kind text not null check (kind in ('app', 'request', 'code', 'refresh')),
  key text not null,
  data jsonb not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  primary key (kind, key)
);
create index client_oauth_created_idx on client_oauth (kind, created_at);
alter table client_oauth enable row level security;
