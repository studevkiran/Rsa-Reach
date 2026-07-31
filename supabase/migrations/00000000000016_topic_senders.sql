-- The live-chat feed needs to show *who* sent each message, but
-- profiles_select (00000000000004_rls_policies.sql) deliberately only
-- lets a caller read their own profile row (or an admin's own district).
-- Broadening that policy would expose email/role/violation_count/district
-- to every user. Instead, expose the minimum needed — id + display_name —
-- scoped to senders of messages in a topic the caller can already view via
-- app_private.can_view_topic, the same helper topics/messages RLS uses.
create or replace function public.get_topic_senders(p_topic_id uuid)
returns table (id uuid, display_name text)
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select p.id, p.display_name
  from public.profiles p
  where app_private.can_view_topic(p_topic_id)
    and p.id in (
      select m.sender_id from public.messages m where m.topic_id = p_topic_id
    );
$$;

revoke all on function public.get_topic_senders(uuid) from public, anon;
grant execute on function public.get_topic_senders(uuid) to authenticated;
