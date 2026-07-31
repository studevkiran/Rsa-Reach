-- Enable Postgres Changes for the live-chat screen. RLS on messages/topics
-- (see 00000000000004_rls_policies.sql) is evaluated per subscriber at
-- delivery time, so this does not widen visibility beyond what a client
-- could already SELECT directly — it only pushes those same rows live.
-- Free-form Realtime Broadcast is intentionally not used anywhere in this
-- project (see SPEC.md Phase 2 reactions notes on spoofing/injection risk).
alter publication supabase_realtime add table public.messages;
alter publication supabase_realtime add table public.topics;
