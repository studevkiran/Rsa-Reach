// Shared Supabase client for all static pages. Loaded after env.js.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const env = window.__ENV || {};

export const isConfigured = Boolean(env.SUPABASE_URL && env.SUPABASE_ANON_KEY);

if (!isConfigured) {
  console.error(
    "Missing Supabase config. Copy public/js/env.example.js to public/js/env.js and fill in your project values."
  );
}

export const supabase = isConfigured
  ? createClient(env.SUPABASE_URL, env.SUPABASE_ANON_KEY, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    })
  : null;
