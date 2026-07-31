-- Reactions: purely expressive, zero points (see SPEC.md PHASE 2: REACTIONS).
-- Rows in an RLS-governed table, distributed via Postgres changes — never
-- a free-form Realtime broadcast payload, which any client could publish
-- arbitrary content to (spoofing, flooding, payload injection).

-- Strict enum via FK to an allowed-values table, not a CHECK constraint,
-- so RSAMDIO can extend the set later without a migration. The frontend
-- renders from a local asset map keyed by `code` only — never
-- client-supplied renderable content.
create table public.reaction_types (
  code text primary key
);

insert into public.reaction_types (code) values ('spark');

create table public.reactions (
  id             uuid primary key default gen_random_uuid(),
  message_id     uuid not null references public.messages (id) on delete cascade,
  reactor_id     uuid not null references public.profiles (id),
  reaction_type  text not null references public.reaction_types (code),
  created_at     timestamptz not null default now(),
  unique (message_id, reactor_id, reaction_type)
);

create index reactions_message_id_idx on public.reactions (message_id);

alter table public.reaction_types enable row level security;
alter table public.reactions enable row level security;

create policy reaction_types_select on public.reaction_types
  for select to authenticated
  using (true);

create policy reaction_types_write_rsamdio on public.reaction_types
  for all to authenticated
  using (app_private.is_rsamdio())
  with check (app_private.is_rsamdio());

-- Same visibility as the underlying message: if you can't see the topic,
-- you can't see reactions on its messages either.
create policy reactions_select on public.reactions
  for select to authenticated
  using (
    exists (
      select 1 from public.messages m
      where m.id = reactions.message_id
        and app_private.can_view_topic(m.topic_id)
    )
  );

create policy reactions_insert on public.reactions
  for insert to authenticated
  with check (
    app_private.is_active()
    and reactor_id = auth.uid()
    and exists (
      select 1 from public.messages m
      join public.topics t on t.id = m.topic_id
      where m.id = reactions.message_id
        and t.status = 'live'
        and t.expires_at > now()
    )
  );

-- No update/delete policies: a reaction, once given, is not editable.
-- (Removing/toggling reactions is a product decision not specified yet.)

grant select, insert, update, delete on public.reaction_types to authenticated;
grant select, insert on public.reactions to authenticated;

-- ---------------------------------------------------------------------
-- BEFORE INSERT: reject on behalf of another user, and rate-limit.
-- Unlike the moderation trigger, a blocked reaction has no side effect
-- worth preserving across a rollback, so a plain RAISE EXCEPTION is
-- correct here (no RETURN NULL / autonomous-write complexity needed).
-- ---------------------------------------------------------------------
create or replace function app_private.moderate_reaction()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_rate_limit int;
  v_recent_count int;
begin
  if not app_private.is_active() then
    raise exception 'Only active users may react';
  end if;

  if NEW.reactor_id is distinct from auth.uid() then
    raise exception 'Cannot react on behalf of another user';
  end if;

  select coalesce((value->>'value')::int, 10) into v_rate_limit
  from public.config where key = 'reaction_rate_limit_per_minute';
  v_rate_limit := coalesce(v_rate_limit, 10);

  select count(*) into v_recent_count
  from public.reactions
  where reactor_id = NEW.reactor_id
    and created_at > now() - interval '60 seconds';

  if v_recent_count >= v_rate_limit then
    raise exception 'Rate limit exceeded: slow down before reacting again';
  end if;

  return NEW;
end;
$func$;

create trigger reactions_moderate
  before insert on public.reactions
  for each row execute function app_private.moderate_reaction();

insert into public.config (key, value) values
  ('reaction_rate_limit_per_minute', '{"value": 10}'::jsonb)
on conflict (key) do nothing;
