alter table clients add column config_access text not null default 'none'
  check (config_access in ('none', 'read', 'propose'));

alter table slices add column level text not null default 'custom'
  check (level in ('read', 'write', 'secret', 'custom'));

update slices s set level = case
  when a.kind = 'secret' then 'secret'
  when a.kind = 'gmail' and (s.scope like '%gmail.readonly%' or (s.tools is not null and s.tools <@ array['search', 'read'])) then 'read'
  when a.kind = 'gmail' and s.scope like '%gmail.modify%' then 'write'
  when a.kind = 'http' and (s.methods is null or s.methods <@ array['GET', 'HEAD']) then 'read'
  else 'custom'
end
from accounts a
where a.id = s.account_id;

alter table slices add constraint slices_name_reserved check (name <> 'latchkey' and left(name, 10) <> 'latchkey__');

create table proposals (
  id uuid primary key default gen_random_uuid(),
  client_id text not null references clients(id) on delete cascade,
  agent text not null default '' check (length(agent) <= 120),
  title text not null check (length(title) between 1 and 100),
  reason text not null default '' check (length(reason) <= 1000),
  changes jsonb not null,
  original_changes jsonb,
  status text not null default 'pending'
    check (status in ('pending', 'applied', 'rejected', 'failed', 'expired')),
  note text,
  error text,
  results jsonb,
  decided_at timestamptz,
  decided_by text references passkeys(id) on delete set null,
  created_at timestamptz not null default now()
);
create index proposals_pending on proposals (created_at desc) where status = 'pending';
alter table proposals enable row level security;
