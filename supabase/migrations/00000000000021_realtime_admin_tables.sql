-- district-admin.html and rsamdio-console.html subscribe to Postgres
-- Changes on districts, denylist, blocked_attempts, and audit_log to
-- live-refresh their lists after an action — none of these four tables
-- were ever added to the supabase_realtime publication (only messages,
-- topics, and profiles were, in 00000000000015 and 00000000000019), so
-- those subscriptions were silently inert. RLS already scopes what each
-- subscriber actually receives (blocked_attempts_select is
-- district-scoped for admins, audit_log_select_rsamdio is RSAMDIO-only,
-- etc.) — this only turns delivery on for rows a subscriber could
-- already SELECT directly.
alter publication supabase_realtime add table public.districts;
alter publication supabase_realtime add table public.denylist;
alter publication supabase_realtime add table public.blocked_attempts;
alter publication supabase_realtime add table public.audit_log;
