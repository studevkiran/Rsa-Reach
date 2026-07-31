-- Core schema: districts, profiles, topics, messages, denylist, config, notifications.
-- app_private holds RLS-helper functions and trigger internals; it is never
-- exposed to PostgREST (only `public` is in the API schema list), so nothing
-- in here is directly callable by clients.
create schema if not exists app_private;

-- =========================================================================
-- districts
-- =========================================================================
create table public.districts (
  id          uuid primary key default gen_random_uuid(),
  name        text not null unique,
  created_at  timestamptz not null default now()
);

-- =========================================================================
-- profiles (1:1 with auth.users)
-- =========================================================================
create table public.profiles (
  id               uuid primary key references auth.users (id) on delete cascade,
  district_id      uuid references public.districts (id),
  role             text not null default 'user'
                     check (role in ('rsamdio', 'district_admin', 'user')),
  status           text not null default 'pending'
                     check (status in ('pending', 'active', 'rejected', 'suspended')),
  display_name     text,
  email            text,
  violation_count  int not null default 0 check (violation_count >= 0),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  -- RSAMDIO is cross-district and has no home district; every other role
  -- must belong to exactly one district (chosen at request time).
  constraint profiles_district_by_role check (
    (role = 'rsamdio' and district_id is null) or
    (role in ('district_admin', 'user') and district_id is not null)
  )
);

create index profiles_district_id_idx on public.profiles (district_id);
create index profiles_role_idx on public.profiles (role);

-- =========================================================================
-- topics
-- =========================================================================
create table public.topics (
  id             uuid primary key default gen_random_uuid(),
  title          text not null check (char_length(btrim(title)) > 0),
  description    text,
  requested_by   uuid not null references public.profiles (id),
  status         text not null default 'pending'
                   check (status in ('pending', 'live', 'rejected')),
  approved_by    uuid references public.profiles (id),
  approved_at    timestamptz,
  -- Fixed at approval time, never extended by activity. Set only by the
  -- app_private.enforce_topic_changes trigger, never by client input.
  expires_at     timestamptz,
  -- Flipped by pg_cron for UI/housekeeping only. Visibility is always
  -- computed live from expires_at in RLS, never from this flag.
  housekeeping_expired boolean not null default false,
  created_at     timestamptz not null default now()
);

create index topics_status_idx on public.topics (status);
create index topics_expires_at_idx on public.topics (expires_at);
create index topics_requested_by_idx on public.topics (requested_by);

-- =========================================================================
-- messages
-- =========================================================================
create table public.messages (
  id          uuid primary key default gen_random_uuid(),
  topic_id    uuid not null references public.topics (id),
  sender_id   uuid not null references public.profiles (id),
  body        text not null check (char_length(btrim(body)) > 0),
  created_at  timestamptz not null default now()
);

create index messages_topic_id_idx on public.messages (topic_id);
create index messages_sender_id_created_at_idx on public.messages (sender_id, created_at);

-- =========================================================================
-- denylist (moderation)
-- =========================================================================
create table public.denylist (
  id          uuid primary key default gen_random_uuid(),
  term        text not null unique,
  language    text not null default 'en' check (language in ('en', 'kn', 'hi')),
  created_by  uuid references public.profiles (id),
  created_at  timestamptz not null default now()
);

-- =========================================================================
-- config (key/value, RSAMDIO-managed)
-- =========================================================================
create table public.config (
  key         text primary key,
  value       jsonb not null,
  updated_at  timestamptz not null default now()
);

-- =========================================================================
-- notifications (district-scoped, e.g. auto-suspend alerts to admins)
-- =========================================================================
create table public.notifications (
  id           uuid primary key default gen_random_uuid(),
  district_id  uuid references public.districts (id),
  title        text not null,
  body         text not null,
  is_read      boolean not null default false,
  created_at   timestamptz not null default now()
);

create index notifications_district_id_idx on public.notifications (district_id);
