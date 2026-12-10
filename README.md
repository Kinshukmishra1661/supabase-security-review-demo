# Supabase security review: worked example

I review Supabase apps before launch. This repo is a complete example of one review: the app as it was written, the tests I ran against it, the fixes, and the report.

DemoDesk is fictional. It's a small multi-tenant app (organisations, projects, tasks, invoices, file attachments) with ten problems I planted on purpose, the kind I keep seeing in apps generated with AI tools. All data is test data and all keys are fake.

The report is in [report/DemoDesk_Supabase_Security_Review.pdf](report/DemoDesk_Supabase_Security_Review.pdf).

## What I found

| # | Rating | Finding |
|---|--------|---------|
| F1 | Critical | No RLS on `invoices`. The anon key alone lists every organisation's invoices. |
| F2 | Critical | Service role key in a `VITE_` variable, so it ships in the browser bundle. |
| F9 | Critical | `send-invoice` has JWT checks off, uses the service role and takes `org_id` and `send_to` from the request. |
| F3 | High | Users can set `platform_role = 'staff'` on their own profile. |
| F4 | High | Projects policy reads the tenant from `user_metadata`, which users can edit. |
| F5 | High | Any logged-in user can insert tasks into another organisation. |
| F6 | High | `SECURITY DEFINER` revenue function callable by anonymous visitors. |
| F7 | High | The bucket holding signed contracts is public. |
| F8 | Medium | `team_directory` view runs with its owner's rights and skips RLS. |
| F10 | Medium | Per-row policy function and missing indexes: 1.5 s for a dashboard count on 302k rows. |

After the fixes all nine security issues are blocked, the 8 normal-use checks pass, and the dashboard query takes about 30 ms.

## What's in the repo

```
supabase/local_supabase_shim.sql              Supabase roles, default grants, auth.uid()/auth.jwt() for plain Postgres
supabase/migrations/001_demodesk_schema.sql   the app as first written; problems marked [planted Fx]
supabase/seed.sql                             two test organisations, plus 300k rows for the timing test
supabase/functions/send-invoice/              the Edge Function as first written
client/                                       front-end env file and Supabase client as first written
fixes/002_security_fixes.sql                  one migration that fixes every database finding
fixes/                                        fixed Edge Function, config.toml and env file
tests/audit.py                                signs in as each role and organisation and runs every probe
results/before.json, results/after.json       output of the last run
report/                                       the report, PDF and HTML
```

## Running it

You need PostgreSQL 15 or newer and Python 3.

```bash
pip install "psycopg[binary]"
PGHOST=localhost PGPORT=5432 PGUSER=postgres bash scripts/run_audit.sh
```

The script builds the database, runs the probes, applies the fix migration and runs them again. Each finding prints as LEAK or safe.

## How the tests act as different users

The Supabase API switches to the `anon` or `authenticated` role and puts the caller's JWT claims in `request.jwt.claims`; policies read them through `auth.uid()` and `auth.jwt()`. The tests do the same inside a transaction that's always rolled back. The users are an anonymous visitor, an owner and a member of one organisation, the owner of a second organisation, and a member who edited their own `user_metadata`.

## Contact

If you'd like a review like this for your own Supabase app, you can find me on Upwork (Kinshuk Mishra). I do them at a fixed price.
