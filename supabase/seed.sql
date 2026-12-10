-- Test data: two tenants plus bulk rows for the performance check. All fictional.
insert into auth.users (id, email, raw_user_meta_data) values
  ('a0000000-0000-0000-0000-00000000000a', 'alice@alpha.test', '{"org_id":"aaaaaaaa-0000-0000-0000-000000000001"}'),
  ('a0000000-0000-0000-0000-0000000000a2', 'amir@alpha.test',  '{"org_id":"aaaaaaaa-0000-0000-0000-000000000001"}'),
  ('b0000000-0000-0000-0000-00000000000b', 'bea@beta.test',    '{"org_id":"bbbbbbbb-0000-0000-0000-000000000002"}');

insert into public.organizations (id, name, plan) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Alpha Studio (fictional)',   'pro'),
  ('bbbbbbbb-0000-0000-0000-000000000002', 'Beta Logistics (fictional)', 'pro');

insert into public.org_members (org_id, user_id, member_role) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-00000000000a', 'owner'),
  ('aaaaaaaa-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-0000000000a2', 'member'),
  ('bbbbbbbb-0000-0000-0000-000000000002', 'b0000000-0000-0000-0000-00000000000b', 'owner');

insert into public.profiles (id, full_name, email) values
  ('a0000000-0000-0000-0000-00000000000a', 'Alice Alpha', 'alice@alpha.test'),
  ('a0000000-0000-0000-0000-0000000000a2', 'Amir Alpha',  'amir@alpha.test'),
  ('b0000000-0000-0000-0000-00000000000b', 'Bea Beta',    'bea@beta.test');

insert into public.projects (org_id, name, budget_usd) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Alpha rebrand', 12000),
  ('bbbbbbbb-0000-0000-0000-000000000002', 'Beta fleet tracker (confidential)', 85000);

insert into public.tasks (org_id, title, created_by) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Alpha: draft logo', 'a0000000-0000-0000-0000-00000000000a'),
  ('bbbbbbbb-0000-0000-0000-000000000002', 'Beta: renegotiate carrier contract', 'b0000000-0000-0000-0000-00000000000b');

insert into public.invoices (org_id, customer_email, amount_usd, status) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'client1@customer.test', 4200, 'paid'),
  ('bbbbbbbb-0000-0000-0000-000000000002', 'cfo@bigshipper.test',  48500, 'sent'),
  ('bbbbbbbb-0000-0000-0000-000000000002', 'ops@bigshipper.test',  12750, 'draft');

insert into storage.objects (bucket_id, name, owner) values
  ('attachments', 'bbbbbbbb-0000-0000-0000-000000000002/contract-signed.pdf', 'b0000000-0000-0000-0000-00000000000b');

-- Bulk data for the performance check: 300 more orgs, 3,000 users, 300,000 tasks.
insert into auth.users (id, email)
select gen_random_uuid(), 'user' || g || '@bulk.test' from generate_series(1, 3000) g;

insert into public.organizations (name)
select 'Bulk org ' || g from generate_series(1, 300) g;

insert into public.org_members (org_id, user_id, member_role)
select o.id, u.id, 'member'
from (select id, row_number() over (order by email) rn from auth.users where email like '%@bulk.test') u
join (select id, row_number() over (order by name) rn from public.organizations where name like 'Bulk org %') o
  on o.rn = ((u.rn - 1) % 300) + 1;

insert into public.tasks (org_id, title, status)
select o.id, 'Bulk task ' || g, case when g % 4 = 0 then 'done' else 'open' end
from generate_series(1, 300000) g
join (select id, row_number() over (order by name) rn from public.organizations where name like 'Bulk org %') o
  on o.rn = (g % 300) + 1;

-- Give Alice 2,000 tasks too, so a normal member query returns a realistic page.
insert into public.tasks (org_id, title, created_by)
select 'aaaaaaaa-0000-0000-0000-000000000001', 'Alpha task ' || g, 'a0000000-0000-0000-0000-00000000000a'
from generate_series(1, 2000) g;

analyze;
