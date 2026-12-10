// DemoDesk Edge Function: emails an invoice to the customer.
// [planted F9] uses the service role and trusts org_id / invoice_id from the
// request body. It never checks who is calling or whether they belong to the org,
// so any caller can make DemoDesk email any organisation's invoice anywhere.
import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (req) => {
  const { org_id, invoice_id, send_to } = await req.json();
  const admin = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  );
  const { data: invoice } = await admin
    .from("invoices").select("*")
    .eq("org_id", org_id).eq("id", invoice_id).single();
  // ... sends `invoice` to `send_to` (any address the caller chooses)
  return new Response(JSON.stringify({ sent: !!invoice, to: send_to }), {
    headers: { "Content-Type": "application/json" },
  });
});
