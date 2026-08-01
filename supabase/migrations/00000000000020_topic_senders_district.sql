-- Re-declares public.get_topic_senders (00000000000016_topic_senders.sql)
-- to also return the sender's district name, matching design-reference's
-- chat.html bubble (name + small district pill). Not a new exposure —
-- district_id already sits on the same profiles row this function reads,
-- and district names are already readable by any authenticated caller
-- (districts_select_authenticated, 00000000000004_rls_policies.sql) — this
-- just joins it in for the one RPC that already exists to serve the chat feed.
drop function if exists public.get_topic_senders(uuid);

create or replace function public.get_topic_senders(p_topic_id uuid)
returns table (id uuid, display_name text, district_name text)
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select p.id, p.display_name, d.name
  from public.profiles p
  left join public.districts d on d.id = p.district_id
  where app_private.can_view_topic(p_topic_id)
    and p.id in (
      select m.sender_id from public.messages m where m.topic_id = p_topic_id
    );
$$;

revoke all on function public.get_topic_senders(uuid) from public, anon;
grant execute on function public.get_topic_senders(uuid) to authenticated;
