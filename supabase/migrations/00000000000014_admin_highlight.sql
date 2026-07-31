-- Admin highlight (SPEC.md PHASE 2: ADMIN HIGHLIGHT): a District Admin
-- (own district only) or RSAMDIO may highlight a message once, awarding
-- its author +15 points. Logged to the audit table.

alter table public.messages add column highlighted_by uuid references public.profiles (id);
alter table public.messages add column highlighted_at timestamptz;

insert into public.config (key, value) values
  ('highlight_rate_limit_per_minute', '{"value": 10}'::jsonb)
on conflict (key) do nothing;

create or replace function public.highlight_message(p_message_id uuid)
returns table (ok boolean, reason text)
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
  v_author_id uuid;
  v_author_district uuid;
  v_rate_limit int;
  v_recent_count int;
begin
  select role, status, district_id into v_caller
  from public.profiles where id = auth.uid();

  if not (v_caller.status = 'active' and v_caller.role in ('district_admin', 'rsamdio')) then
    return query select false, 'not_authorized';
    return;
  end if;

  select sender_id into v_author_id from public.messages where id = p_message_id;
  if v_author_id is null then
    return query select false, 'message_not_found';
    return;
  end if;

  if v_caller.role = 'district_admin' then
    select district_id into v_author_district from public.profiles where id = v_author_id;
    if v_author_district is distinct from v_caller.district_id then
      return query select false, 'not_authorized';
      return;
    end if;
  end if;

  select coalesce((value->>'value')::int, 10) into v_rate_limit
  from public.config where key = 'highlight_rate_limit_per_minute';
  v_rate_limit := coalesce(v_rate_limit, 10);

  select count(*) into v_recent_count
  from public.points_ledger
  where awarded_by = auth.uid()
    and reason_code = 'admin_highlight'
    and created_at > now() - interval '60 seconds';

  if v_recent_count >= v_rate_limit then
    return query select false, 'rate_limited';
    return;
  end if;

  update public.messages
  set highlighted_by = auth.uid(), highlighted_at = now()
  where id = p_message_id and highlighted_at is null;

  if not found then
    return query select false, 'already_highlighted';
    return;
  end if;

  perform app_private.award_points(v_author_id, 'admin_highlight', 15, p_message_id, auth.uid());

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'admin_highlight', 'messages', p_message_id, jsonb_build_object('author_id', v_author_id));

  return query select true, null::text;
end;
$func$;

revoke all on function public.highlight_message(uuid) from public, anon;
grant execute on function public.highlight_message(uuid) to authenticated;
