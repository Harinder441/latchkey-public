update slices set tools = tools || array['list_sheets', 'read_sheet']
where level = 'read' and tools = array['search', 'list_folder', 'read']
  and account_id in (select id from accounts where kind = 'gdrive');
