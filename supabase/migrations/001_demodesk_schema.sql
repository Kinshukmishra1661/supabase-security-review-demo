-- DemoDesk: a FICTIONAL multi-tenant B2B app (teams, projects, tasks, invoices),
-- written the way many AI-generated Supabase apps look on day one.
-- It contains deliberately planted security and performance issues so the
-- audit process can be shown end to end. Each one is marked [planted Fx].

-- ---------- Tables ----------
create table public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  plan text not null default 'free',
  created_at timestamptz not null default now()
);

create table public.org_members (
  org_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  member_role text not null default 'member' check (member_role in ('owner','admin','member')),
  primary key (org_id, user_id)
);
-- [planted F10] no index on org_members(user_id); every RLS check looks members up by user_id

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  email text,
  platform_role text not null default 'user' check (platform_role in ('user','staff')),  -- 'staff' sees every org
  updated_at timestamptz not null default now()
);

create table public.projects (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.organizations(id) on delete cascade,
  name text not null,
  budget_usd numeric(12,2) not null default 0
);

create table public.tasks (
  id bigserial primary key,
  org_id uuid not null references public.organizations(id) on delete cascade,
  project_id uuid references public.projects(id) on delete cascade,
  title text not null,
  status text not null default 'open',
  created_by uuid references auth.users(id)
);
-- [planted F10] no index on tasks(org_id)

create table public.invoices (
  id bigserial primary key,
  org_id uuid not null references public.organizations(id) on delete cascade,
  customer_email text not null,
  amount_usd numeric(12,2) not null,
  status text not null default 'draft'
);

-- ---------- Helper ----------
create or replace function public.is_member(p_org uuid) returns boolean
language sql stable as $$
  select exists (select 1 from public.org_members m
                 where m.org_id = p_org and m.user_id = auth.uid())
$$;

-- ---------- Row Level Security ----------
alter table public.organizations enable row level security;
alter table public.org_members   enable row level security;
alter table public.profiles      enable row level security;
alter table public.projects      enable row level security;
alter table public.tasks         enable row level security;
-- [planted F1] RLS never enabled on public.invoices ("we'll add it later")

create policy "members read their orgs" on public.organizations
  for select to authenticated using (public.is_member(id));

create policy "members read memberships" on public.org_members
  for select to authenticated using (user_id = auth.uid());

-- [planted F3] users may update their own profile row, every column included,
-- so a user can set platform_role = 'staff' on themselves
create policy "users read own profile" on public.profiles
  for select to authenticated using (id = auth.uid());
create policy "users update own profile" on public.profiles
  for update to authenticated using (id = auth.uid());

-- [planted F4] tenant is taken from user_metadata in the JWT, which the user can edit
create policy "org projects" on public.projects
  for select to authenticated
  using (org_id = (auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid);

create policy "members read tasks" on public.tasks
  for select to authenticated using (public.is_member(org_id));
-- [planted F5] insert only checks that the caller is logged in, not that the org is theirs
create policy "logged in users create tasks" on public.tasks
  for insert to authenticated with check (auth.role() = 'authenticated');

-- ---------- Reporting helpers ----------
-- [planted F6] SECURITY DEFINER, no membership check, no fixed search_path,
-- and executable by anon (Supabase default privileges)
create or replace function public.get_org_revenue(p_org uuid)
returns numeric
language sql security definer as $$
  select coalesce(sum(amount_usd), 0) from public.invoices where org_id = p_org
$$;

-- [planted F8] plain view runs with the owner's rights, so RLS on the base tables is skipped
create view public.team_directory as
  select m.org_id, m.user_id, m.member_role, p.full_name, p.email
  from public.org_members m join public.profiles p on p.id = m.user_id;

-- ---------- Storage ----------
-- [planted F7] attachments bucket is public; paths are <org_id>/<file>
insert into storage.buckets (id, name, public) values ('attachments', 'attachments', true);
