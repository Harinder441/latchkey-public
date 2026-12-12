alter table accounts drop constraint accounts_kind_check;
alter table accounts add constraint accounts_kind_check check (kind in ('mcp', 'gmail', 'gdrive', 'http', 'secret'));
