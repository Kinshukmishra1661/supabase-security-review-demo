// [planted F2] admin client created in browser code. Anything prefixed VITE_ is
// compiled into the public JavaScript bundle, so every visitor gets this key,
// and the service role bypasses all Row Level Security.
import { createClient } from "@supabase/supabase-js";

export const supabaseAdmin = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY,
);
