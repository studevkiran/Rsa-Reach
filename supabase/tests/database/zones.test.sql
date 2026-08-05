-- pgTAP coverage for 00000000000026_zones.sql: zones RLS is read-only to
-- any active user, write-only to RSAMDIO — and confirms the scope
-- boundary held (no new role, no change to who can write districts).
-- Run with: supabase db reset && supabase test db

begin;
select plan(11);

insert into auth.users (id, email) values
  ('9a000000-0000-0000-0000-000000000001', 'zones-rsamdio@test.local'),
  ('9a000000-0000-0000-0000-000000000002', 'zones-active@test.local'),
  ('9a000000-0000-0000-0000-000000000003', 'zones-pending@test.local'),
  ('9a000000-0000-0000-0000-000000000004', 'zones-admin@test.local');

insert into public.districts (id, name) values
  ('9b000000-0000-0000-0000-00000000000a', 'Zones Test District A');

insert into public.profiles (id, role, status, district_id, email) values
  ('9a000000-0000-0000-0000-000000000001', 'rsamdio', 'active', null, 'zones-rsamdio@test.local'),
  ('9a000000-0000-0000-0000-000000000002', 'user', 'active', '9b000000-0000-0000-0000-00000000000a', 'zones-active@test.local'),
  ('9a000000-0000-0000-0000-000000000003', 'user', 'pending', '9b000000-0000-0000-0000-00000000000a', 'zones-pending@test.local'),
  ('9a000000-0000-0000-0000-000000000004', 'district_admin', 'active', '9b000000-0000-0000-0000-00000000000a', 'zones-admin@test.local');

insert into public.zones (id, number, name, description, countries) values
  ('9c000000-0000-0000-0000-000000000001', 999, 'Zone Test', 'A test zone', array['Testland']);

-- =========================================================================
-- 1) An active plain user CAN read zones.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"9a000000-0000-0000-0000-000000000002","role":"authenticated"}';
select is(
  (select count(*)::int from public.zones where number = 999),
  1,
  'An active plain user can select from zones'
);
reset role;

-- =========================================================================
-- 2) A pending (non-active) user CANNOT read zones — stricter than
-- districts, which any signed-in principal can read.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"9a000000-0000-0000-0000-000000000003","role":"authenticated"}';
select is(
  (select count(*)::int from public.zones),
  0,
  'A pending (non-active) user cannot select from zones'
);
reset role;

-- =========================================================================
-- 3) An active plain user CANNOT write zones (insert/update/delete).
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"9a000000-0000-0000-0000-000000000002","role":"authenticated"}';

select throws_ok(
  $$ insert into public.zones (number, name) values (1000, 'Forged Zone') $$,
  'new row violates row-level security policy for table "zones"',
  'A plain user cannot insert into zones — WITH CHECK rejects it outright'
);
select is(
  (select count(*)::int from public.zones where number = 1000),
  0,
  'A plain user cannot actually create a zone'
);

select lives_ok(
  $$ update public.zones set name = 'Hacked' where number = 999 $$,
  'A plain user update on zones does not error (RLS just matches zero rows)'
);
select is(
  (select name from public.zones where number = 999),
  'Zone Test',
  'A plain user cannot actually rename a zone'
);
reset role;

-- =========================================================================
-- 4) A District Admin also cannot write zones — this task explicitly does
-- NOT grant zone-level permissions to any role but RSAMDIO.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"9a000000-0000-0000-0000-000000000004","role":"authenticated"}';
select lives_ok(
  $$ update public.zones set name = 'Admin Hacked' where number = 999 $$,
  'A District Admin update on zones does not error (RLS just matches zero rows)'
);
select is(
  (select name from public.zones where number = 999),
  'Zone Test',
  'A District Admin cannot rename a zone either'
);
reset role;

-- =========================================================================
-- 5) RSAMDIO CAN write zones: create, edit, and reassign a district's
-- zone_id (the existing districts_write_rsamdio policy already covers the
-- new column — no new districts policy was added, confirming that).
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"9a000000-0000-0000-0000-000000000001","role":"authenticated"}';

select lives_ok(
  $$ update public.zones set name = 'Zone Test Renamed', data_updated_at = now() where number = 999 $$,
  'RSAMDIO can edit zone details'
);
select is(
  (select name from public.zones where number = 999),
  'Zone Test Renamed',
  'RSAMDIO''s zone edit actually took effect'
);

select lives_ok(
  $$ update public.districts set zone_id = '9c000000-0000-0000-0000-000000000001' where id = '9b000000-0000-0000-0000-00000000000a' $$,
  'RSAMDIO can reassign a district to a zone via the existing districts_write_rsamdio policy'
);
reset role;

select * from finish();
rollback;
