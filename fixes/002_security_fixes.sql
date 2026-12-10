-- Fixes for every database finding in the DemoDesk audit.
-- Apply after 001. Each block names the finding it closes.

begin;

-- ---------- Shared helpers (fix for F10 and the recursion trap) ----------
-- SECURITY DEFINER so policies can look up the caller's memberships without
-- tripping RLS on org_members (which would otherwise recurse), with a fixed,
-- empty search_path so nobody can shadow the tables it reads.
create or replace function public.user_org_ids()
returns setof uuid
language sql stable security definer set search_path = '' as $$
  select m.org_id from public.org_members m where m.user_id = (select auth.uid())
$$;

create or replace function public.is_member(p_org uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.org_members m
                 where m.org_id = p_org and m.user_id = (select auth.uid()))
$$;

create or replace function public.is_org_admin(p_org uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.org_members m
                 where m.org_id = p_org and m.user_id = (select auth.uid())
                   and m.member_role in ('owner','admin'))
$$;

revoke execute on function public.user_org_ids(), public.is_member(uuid), public.is_org_admin(uuid) from anon, public;
grant  execute on function public.user_org_ids(), public.is_member(uuid), public.is_org_admin(uuid) to authenticated;

-- ---------- F10: indexes the policies need ----------
create index if not exists org_members_user_id_idx on public.org_members (user_id);
create index if not exists tasks_org_id_idx        on public.tasks (org_id);
create index if not exists invoices_org_id_idx     on public.invoices (org_id);
create index if not exists projects_org_id_idx     on public.projects (org_id);

-- ---------- F1: invoices had no RLS ----------
alter table public.invoices enable row level security;
create policy "members read org invoices" on public.invoices
  for select to authenticated using (org_id in (select public.user_org_ids()));
create policy "admins write org invoices" on public.invoices
  for all to authenticated
  using (public.is_org_admin(org_id)) with check (public.is_org_admin(org_id));
revoke all on public.invoices from anon;

-- ---------- F3: users could promote themselves to staff ----------
-- Column-level privilege: authenticated users may only change their own name.
revoke update on public.profiles from authenticated;
grant  update (full_name, updated_at) on public.profiles to authenticated;
drop policy "users update own profile" on public.profiles;
create policy "users update own profile" on public.profiles
  for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));
-- Teammates can see each other's names and emails (needed by the team directory).
create policy "members read teammates" on public.profiles
  for select to authenticated
  using (exists (select 1 from public.org_members m
                 where m.user_id = profiles.id
                   and m.org_id in (select public.user_org_ids())));

-- ---------- F4: tenant came from user-editable user_metadata ----------
drop policy "org projects" on public.projects;
create policy "members read org projects" on public.projects
  for select to authenticated using (org_id in (select public.user_org_ids()));

-- ---------- F5: anyone logged in could write into any org ----------
drop policy "logged in users create tasks" on public.tasks;
create policy "members create tasks in their orgs" on public.tasks
  for insert to authenticated
  with check (org_id in (select public.user_org_ids()) and created_by = (select auth.uid()));
-- F10: same rule, written so Postgres evaluates the membership list once per query
drop policy "members read tasks" on public.tasks;
create policy "members read tasks" on public.tasks
  for select to authenticated using (org_id in (select public.user_org_ids()));

-- Members see all memberships of their own orgs (fixes the directory showing only yourself).
drop policy "members read memberships" on public.org_members;
create policy "members read org memberships" on public.org_members
  for select to authenticated using (org_id in (select public.user_org_ids()));

-- ---------- F6: revenue function readable by anyone ----------
create or replace function public.get_org_revenue(p_org uuid)
returns numeric
language sql stable security invoker set search_path = '' as $$
  select coalesce(sum(i.amount_usd), 0) from public.invoices i where i.org_id = p_org
$$;
revoke execute on function public.get_org_revenue(uuid) from anon, public;
grant  execute on function public.get_org_revenue(uuid) to authenticated;

-- ---------- F8: view skipped RLS ----------
alter view public.team_directory set (security_invoker = true);
revoke all on public.team_directory from anon;

-- ---------- F7: public attachments bucket ----------
update storage.buckets set public = false where id = 'attachments';
alter table storage.objects enable row level security;
create policy "members read their org's files" on storage.objects
  for select to authenticated
  using (bucket_id = 'attachments'
         and split_part(name, '/', 1)::uuid in (select public.user_org_ids()));
-- On hosted Supabase use (storage.foldername(name))[1] instead of split_part.

commit;
