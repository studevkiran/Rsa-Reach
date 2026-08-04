-- Zones: an organisational grouping ABOVE districts, for display/reporting
-- only. Per explicit scope: no zone_admin role, no zone-level permissions,
-- no change to any existing RLS policy, guard trigger, or app_private
-- resolver. The permission model is untouched — RSAMDIO -> District Admin
-- -> User, exactly as before. Zones are read-only metadata to everyone
-- except RSAMDIO, same shape as districts_write_rsamdio below.

create table public.zones (
  id              uuid primary key default gen_random_uuid(),
  number          int not null unique,
  name            text not null,
  description     text,
  countries       text[],
  data_updated_at timestamptz,
  created_at      timestamptz not null default now()
);

alter table public.zones enable row level security;

-- "Readable by any active user" (SCOPE) — deliberately stricter than
-- districts_select_authenticated (any signed-in principal, including
-- pre-profile), since nothing pre-profile needs zone data the way
-- request-access.html needs the districts dropdown.
create policy zones_select_active on public.zones
  for select
  to authenticated
  using (app_private.is_active());

create policy zones_write_rsamdio on public.zones
  for all
  to authenticated
  using (app_private.is_rsamdio())
  with check (app_private.is_rsamdio());

grant select, insert, update, delete on public.zones to authenticated;

-- ---------------------------------------------------------------------
-- Districts gain an optional zone assignment plus optional display-only
-- fields sourced from the MDIO directory. All nullable: existing district
-- rows keep working unchanged with zone_id = null (grouped under
-- "Unassigned" in the console) until seeded.
--
-- No RLS change needed: districts_write_rsamdio (00000000000004) is
-- `for all` with no column list, so it already covers writes to these
-- new columns for RSAMDIO — adding columns to an existing FOR ALL-covered
-- table needs no new policy.
-- ---------------------------------------------------------------------
alter table public.districts
  add column zone_id    uuid references public.zones (id) on delete set null,
  add column drr_name   text,
  add column club_count int,
  add column country    text;

create index districts_zone_id_idx on public.districts (zone_id);

-- Without this, the console's postgres_changes subscription on zones
-- would be silently inert — see 00000000000021_realtime_admin_tables.sql
-- for why this step is easy to forget (districts/denylist/blocked_attempts/
-- audit_log all needed it added after the fact).
alter publication supabase_realtime add table public.zones;
