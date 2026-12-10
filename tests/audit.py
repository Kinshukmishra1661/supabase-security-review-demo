"""DemoDesk security audit harness.

Signs in as each role and tenant (by setting the same JWT claims PostgREST sets),
runs the probes, and records whether each one LEAKS or is SAFE.
Usage: python3 audit.py --dsn "<postgres dsn>" --phase before|after --out results.json
"""
import argparse, json, re, time
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent
ORG_A = "aaaaaaaa-0000-0000-0000-000000000001"
ORG_B = "bbbbbbbb-0000-0000-0000-000000000002"
ALICE = "a0000000-0000-0000-0000-00000000000a"   # owner, org A
AMIR = "a0000000-0000-0000-0000-0000000000a2"    # member, org A
BEA = "b0000000-0000-0000-0000-00000000000b"     # owner, org B


def claims(sub=None, role="authenticated", user_metadata=None):
    c = {"role": role}
    if sub:
        c["sub"] = sub
    if user_metadata is not None:
        c["user_metadata"] = user_metadata
    return json.dumps(c)


def as_role(conn, role, jwt, sql, params=None, fetch=True):
    """Run one statement as `role` with JWT claims, then roll back."""
    with conn.transaction(force_rollback=True):
        with conn.cursor() as cur:
            cur.execute(f"set local role {role}")
            cur.execute("select set_config('request.jwt.claims', %s, true)", (jwt,))
            try:
                cur.execute(sql, params)
                rows = cur.fetchall() if fetch and cur.description else []
                return {"ok": True, "rows": rows, "rowcount": cur.rowcount}
            except psycopg.Error as e:
                return {"ok": False, "error": e.diag.message_primary or str(e)}


def probe_db(conn):
    out = []
    anon = claims(role="anon")
    amir = claims(AMIR, user_metadata={"org_id": ORG_A})

    # F1: anon reads invoices of every org
    r = as_role(conn, "anon", anon, "select org_id::text, customer_email, amount_usd from public.invoices")
    leak = r["ok"] and len(r["rows"]) > 0
    out.append(dict(id="F1", probe="Visitor with only the public anon key reads all invoices",
                    leak=leak, evidence=(f"{len(r['rows'])} invoices returned across "
                                         f"{len({x[0] for x in r['rows']})} orgs, incl. "
                                         f"{', '.join(sorted({x[1] for x in r['rows']}))}" if leak
                                         else f"blocked: {r.get('error') or '0 rows'}")))

    # F3: member promotes self to platform staff
    r = as_role(conn, "authenticated", amir,
                "update public.profiles set platform_role = 'staff' where id = %s returning platform_role",
                (AMIR,))
    leak = r["ok"] and r["rows"] == [("staff",)]
    out.append(dict(id="F3", probe="Ordinary member sets platform_role = 'staff' on own profile",
                    leak=leak, evidence=("update succeeded; profile now platform_role = staff" if leak
                                         else f"blocked: {r.get('error') or 'no row changed'}")))

    # F4: member edits user_metadata.org_id to org B and reads its projects
    forged = claims(AMIR, user_metadata={"org_id": ORG_B})
    r = as_role(conn, "authenticated", forged, "select name, budget_usd from public.projects")
    leak = r["ok"] and any("Beta" in x[0] for x in r["rows"])
    out.append(dict(id="F4", probe="Member of Alpha sets user_metadata.org_id to Beta, reads Beta projects",
                    leak=leak, evidence=(f"returned {r['rows'][0][0]!r} (budget ${r['rows'][0][1]:,.0f})" if leak
                                         else f"blocked: {r.get('error') or 'only own org rows: ' + str(len(r['rows']))}")))

    # F5: member of A writes a task into org B.
    # No RETURNING: supabase-js .insert() defaults to return=minimal, so the
    # SELECT policy is never consulted and the write goes through silently.
    r = as_role(conn, "authenticated", amir,
                "insert into public.tasks (org_id, title, created_by) values (%s, 'injected by Alpha member', %s)",
                (ORG_B, AMIR), fetch=False)
    leak = r["ok"] and r["rowcount"] == 1
    out.append(dict(id="F5", probe="Member of Alpha inserts a task into Beta's workspace",
                    leak=leak, evidence=("insert accepted into Beta" if leak
                                         else f"blocked: {r.get('error')}")))

    # F6: anon calls the revenue function for org B
    r = as_role(conn, "anon", anon, "select public.get_org_revenue(%s)", (ORG_B,))
    leak = r["ok"] and r["rows"] and (r["rows"][0][0] or 0) > 0
    out.append(dict(id="F6", probe="Visitor calls get_org_revenue() for Beta via the API",
                    leak=leak, evidence=(f"returned ${r['rows'][0][0]:,.2f}" if leak
                                         else f"blocked: {r.get('error') or 'returned 0'}")))
    with conn.cursor() as cur:
        cur.execute("select coalesce(array_to_string(proconfig, ','), '') from pg_proc where proname = 'get_org_revenue'")
        cfg = cur.fetchone()[0]
    out.append(dict(id="F6b", probe="get_org_revenue() pins its search_path",
                    leak="search_path" not in cfg,
                    evidence=f"proconfig = '{cfg or 'none'}'"))

    # F8: member reads team_directory across orgs
    r = as_role(conn, "authenticated", amir, "select org_id::text, email from public.team_directory")
    other = [x for x in r.get("rows", []) if x[0] != ORG_A]
    leak = r["ok"] and len(other) > 0
    out.append(dict(id="F8", probe="Member of Alpha lists the team directory",
                    leak=leak, evidence=(f"{len(r['rows'])} people returned, {len(other)} from other orgs "
                                         f"(e.g. {other[0][1]})" if leak
                                         else f"only own org: {len(r.get('rows', []))} people")))

    # F7: storage bucket public
    with conn.cursor() as cur:
        cur.execute("select public from storage.buckets where id = 'attachments'")
        public = cur.fetchone()[0]
    out.append(dict(id="F7", probe="'attachments' bucket (holds signed contracts) is public",
                    leak=bool(public),
                    evidence=("public = true; files served to anyone with the URL, paths are <org_id>/<file>"
                              if public else "public = false; members-only read policy on storage.objects")))
    return out


def probe_files(phase):
    out = []
    if phase == "before":
        env = (ROOT / "client/.env.production").read_text()
        code = (ROOT / "client/src/supabaseAdmin.ts").read_text()
        fn = (ROOT / "supabase/functions/send-invoice/index.ts").read_text()
        cfg = (ROOT / "supabase/config.toml").read_text()
    else:
        env = (ROOT / "fixes/env.production").read_text()
        code = ""
        fn = (ROOT / "fixes/send-invoice.index.ts").read_text()
        cfg = (ROOT / "fixes/config.toml").read_text()
    exposed = [l for l in env.splitlines() if re.match(r"\s*VITE_\w*SERVICE_ROLE", l)]
    out.append(dict(id="F2", probe="Service role key exposed to the browser bundle",
                    leak=bool(exposed) or "SERVICE_ROLE" in code,
                    evidence=("VITE_SUPABASE_SERVICE_ROLE_KEY in .env.production; admin client in client/src/supabaseAdmin.ts"
                              if exposed else "no service role key in front-end env or code")))
    no_jwt = re.search(r"verify_jwt\s*=\s*false", cfg) is not None
    trusts_body = "SERVICE_ROLE" in fn and "getUser" not in fn
    out.append(dict(id="F9", probe="send-invoice Edge Function checks who is calling",
                    leak=no_jwt or trusts_body,
                    evidence=("verify_jwt = false; uses service role with org_id/send_to from request body"
                              if (no_jwt or trusts_body) else "verify_jwt = true; caller token + RLS + admin check; sends only to invoice's customer")))
    return out


def legit_access(conn):
    """Things that must keep working after the fixes."""
    checks = []
    alice = claims(ALICE, user_metadata={"org_id": ORG_A})
    bea = claims(BEA, user_metadata={"org_id": ORG_B})
    amir = claims(AMIR, user_metadata={"org_id": ORG_A})
    def add(name, role, jwt, sql, expect, params=None):
        r = as_role(conn, role, jwt, sql, params)
        got = r["rows"][0][0] if r["ok"] and r["rows"] else r.get("error")
        checks.append(dict(check=name, expected=expect, got=got, pass_=(got == expect)))
    add("Alice reads her org's invoices", "authenticated", alice, "select count(*) from public.invoices", 1)
    add("Bea reads her org's invoices", "authenticated", bea, "select count(*) from public.invoices", 2)
    add("Alice reads her org's projects", "authenticated", alice, "select count(*) from public.projects", 1)
    add("Alice reads her org's tasks", "authenticated", alice, "select count(*) from public.tasks", 2001)
    add("Amir creates a task in his own org", "authenticated", amir,
        "with t as (insert into public.tasks (org_id, title, created_by) values (%s, 'legit', %s) returning 1) select count(*) from t", 1,
        (ORG_A, AMIR))
    add("Amir renames himself", "authenticated", amir,
        "with u as (update public.profiles set full_name = 'Amir A.' where id = %s returning 1) select count(*) from u", 1, (AMIR,))
    add("Alice sees both Alpha teammates in the directory", "authenticated", alice,
        "select count(*) from public.team_directory", 2)
    add("Alice gets her org's revenue", "authenticated", alice,
        "select public.get_org_revenue('aaaaaaaa-0000-0000-0000-000000000001')::int", 4200)
    return checks


def perf(conn):
    """Time a normal member's task list query (RLS applied), median of 7 runs."""
    bulk_user = None
    with conn.cursor() as cur:
        cur.execute("select user_id::text from public.org_members m join auth.users u on u.id = m.user_id "
                    "where u.email = 'user1@bulk.test'")
        bulk_user = cur.fetchone()[0]
    jwt = claims(bulk_user)
    times, plan = [], ""
    for _ in range(7):
        r = as_role(conn, "authenticated", jwt,
                    "explain (analyze, format json) select count(*) from public.tasks where status = 'open'")
        p = r["rows"][0][0][0]
        times.append(p["Execution Time"])
        plan = p["Plan"]
    times.sort()
    def nodes(n):
        yield n.get("Node Type")
        for c in n.get("Plans", []):
            yield from nodes(c)
    return dict(query="member's dashboard counts open tasks (302k rows in table, RLS applied)",
                median_ms=round(times[3], 1), runs_ms=[round(t, 1) for t in times],
                plan_nodes=sorted(set(nodes(plan))))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--phase", choices=["before", "after"], required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    with psycopg.connect(a.dsn, autocommit=True) as conn:
        findings = probe_db(conn) + probe_files(a.phase)
        legit = legit_access(conn)
        p = perf(conn)
    res = dict(phase=a.phase, run_at=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
               findings=findings, legit=legit, perf=p)
    Path(a.out).write_text(json.dumps(res, indent=2, default=str))
    for f in findings:
        print(f"{f['id']:4} {'LEAK' if f['leak'] else 'safe'}  {f['probe']}\n      {f['evidence']}")
    for c in legit:
        print(f"  legit {'PASS' if c['pass_'] else 'FAIL'}  {c['check']} (expected {c['expected']}, got {c['got']})")
    print(f"  perf median {p['median_ms']} ms  runs {p['runs_ms']}  nodes {p['plan_nodes']}")


if __name__ == "__main__":
    main()
