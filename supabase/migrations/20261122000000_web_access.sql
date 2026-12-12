alter table accounts drop constraint accounts_kind_check;
alter table accounts add constraint accounts_kind_check check (kind in ('mcp', 'gmail', 'gdrive', 'http', 'secret', 'web'));
alter table slices add column blocked_paths text[];
alter table audit drop constraint audit_door_check;
alter table audit add constraint audit_door_check check (door in ('mcp', 'proxy', 'secret', 'admin', 'browser'));
