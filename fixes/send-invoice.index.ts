// Fixed DemoDesk Edge Function (closes F9).
// 1. JWT verification is on (config.toml), and we read the caller from it.
// 2. The invoice is loaded with the CALLER's token, so RLS decides access.
// 3. The email always goes to the invoice's own customer, never a caller-chosen address.
// 4. Only org owners/admins may send.
import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (req) => {
  const authHeader = req.headers.get("Authorization");
  if (!authHeader) return new Response("Unauthorized", { status: 401 });

  const supabase = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_ANON_KEY")!,
    { global: { headers: { Authorization: authHeader } } },
  );

  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { invoice_id } = await req.json();
  const { data: invoice } = await supabase
    .from("invoices").select("id, org_id, customer_email, amount_usd")
    .eq("id", invoice_id).single();            // RLS: only the caller's orgs
  if (!invoice) return new Response("Not found", { status: 404 });

  const { data: isAdmin } = await supabase.rpc("is_org_admin", { p_org: invoice.org_id });
  if (!isAdmin) return new Response("Forbidden", { status: 403 });

  // ... send to invoice.customer_email only
  return new Response(JSON.stringify({ sent: true, to: invoice.customer_email }), {
    headers: { "Content-Type": "application/json" },
  });
});
