-- RLS. Every table gets `enable row level security`; nothing is left open.
-- Column-level protection (role/status/district/violation_count immutability,
-- topic approval transitions) is enforced by triggers in the next migration
-- as defense in depth alongside these USING/WITH CHECK clauses.

alter table public.districts     enable row level security;
alter table public.profiles      enable row level security;
alter table public.topics        enable row level security;
alter table public.messages      enable row level security;
alter table public.denylist      enable row level security;
alter table public.config        enable row level security;
alter table public.notifications enable row level security;

-- =========================================================================
-- districts
-- =========================================================================
-- Readable by any signed-in principal: the request-access dropdown is
-- filled in *after* Google/email auth creates an auth.users row but
-- *before* a profiles row (and hence a role) exists.
create policy districts_select_authenticated on public.districts
  for select
  to authenticated
  using (true);

create policy districts_write_rsamdio on public.districts
  for all
  to authenticated
  using (app_private.is_rsamdio())
  with check (app_private.is_rsamdio());

-- =========================================================================
-- profiles
-- =========================================================================
-- CRITICAL: an auth session never implies access on its own. Every policy
-- below keys off status = 'active' (or an explicit self/admin exception),
-- never merely `auth.uid() is not null`.
create policy profiles_select on public.profiles
  for select
  to authenticated
  using (
    id = auth.uid()
    or app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and district_id = app_private.current_district())
  );

-- Self-service access request: a signed-in user may create exactly one
-- profile row for themselves, always starting as a plain pending user.
-- Role/status escalation at creation time is blocked here; the update
-- guard trigger blocks it after the fact.
create policy profiles_insert_self on public.profiles
  for insert
  to authenticated
  with check (
    id = auth.uid()
    and role = 'user'
    and status = 'pending'
    and violation_count = 0
  );

create policy profiles_update on public.profiles
  for update
  to authenticated
  using (
    id = auth.uid()
    or app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and district_id = app_private.current_district())
  )
  with check (
    id = auth.uid()
    or app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and district_id = app_private.current_district())
  );

-- =========================================================================
-- topics
-- =========================================================================
create policy topics_select on public.topics
  for select
  to authenticated
  using (app_private.can_view_topic(id));

create policy topics_insert_active_user on public.topics
  for insert
  to authenticated
  with check (
    app_private.is_active()
    and requested_by = auth.uid()
    and status = 'pending'
  );

create policy topics_update on public.topics
  for update
  to authenticated
  using (
    app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and exists (
      select 1 from public.profiles req
      where req.id = topics.requested_by
      and req.district_id = app_private.current_district()
    ))
    or requested_by = auth.uid()
  )
  with check (
    app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and exists (
      select 1 from public.profiles req
      where req.id = topics.requested_by
      and req.district_id = app_private.current_district()
    ))
    or requested_by = auth.uid()
  );

-- =========================================================================
-- messages
-- =========================================================================
create policy messages_select on public.messages
  for select
  to authenticated
  using (app_private.can_view_topic(topic_id));

create policy messages_insert on public.messages
  for insert
  to authenticated
  with check (
    app_private.is_active()
    and sender_id = auth.uid()
    and exists (
      select 1 from public.topics t
      where t.id = topic_id and t.status = 'live' and t.expires_at > now()
    )
  );

-- No update/delete policies: messages are immutable once posted.

-- =========================================================================
-- denylist
-- =========================================================================
create policy denylist_select_rsamdio on public.denylist
  for select
  to authenticated
  using (app_private.is_rsamdio());

create policy denylist_write_rsamdio on public.denylist
  for all
  to authenticated
  using (app_private.is_rsamdio())
  with check (app_private.is_rsamdio());

-- =========================================================================
-- config
-- =========================================================================
create policy config_select_rsamdio on public.config
  for select
  to authenticated
  using (app_private.is_rsamdio());

create policy config_write_rsamdio on public.config
  for all
  to authenticated
  using (app_private.is_rsamdio())
  with check (app_private.is_rsamdio());

-- =========================================================================
-- notifications
-- =========================================================================
-- No insert/delete policy for any client role: rows are only ever written
-- by the SECURITY DEFINER moderation path (app_private.record_violation),
-- which bypasses RLS as the function owner.
create policy notifications_select on public.notifications
  for select
  to authenticated
  using (
    app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and district_id = app_private.current_district())
  );

create policy notifications_update_mark_read on public.notifications
  for update
  to authenticated
  using (
    app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and district_id = app_private.current_district())
  )
  with check (
    app_private.is_rsamdio()
    or (app_private.is_active_district_admin() and district_id = app_private.current_district())
  );
