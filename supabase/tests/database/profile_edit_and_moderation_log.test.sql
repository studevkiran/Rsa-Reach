-- pgTAP coverage for the profile-edit approval workflow (00000000000017)
-- and the moderation log / clear_violation (00000000000018).
-- Run with: supabase db reset && supabase test db

begin;
select plan(22);

-- =========================================================================
-- Fixtures: three districts (C has no admin yet, for the RSAMDIO
-- cross-district bootstrap test), one RSAMDIO, admins for A and B, plus
-- regular users.
-- =========================================================================
insert into auth.users (id, email) values
  ('a0000000-0000-0000-0000-000000000001', 'rsamdio@test.local'),
  ('a0000000-0000-0000-0000-000000000002', 'admin.a@test.local'),
  ('a0000000-0000-0000-0000-000000000003', 'admin.b@test.local'),
  ('a0000000-0000-0000-0000-000000000004', 'user.a1@test.local'),
  ('a0000000-0000-0000-0000-000000000005', 'user.a2@test.local'),
  ('a0000000-0000-0000-0000-000000000006', 'user.b1@test.local'),
  ('a0000000-0000-0000-0000-000000000007', 'pending.c@test.local');

insert into public.districts (id, name) values
  ('d0000000-0000-0000-0000-00000000000a', 'District A'),
  ('d0000000-0000-0000-0000-00000000000b', 'District B'),
  ('d0000000-0000-0000-0000-00000000000c', 'District C (no admin yet)');

insert into public.profiles (id, role, status, district_id, display_name, club, prefixes) values
  ('a0000000-0000-0000-0000-000000000001', 'rsamdio', 'active', null, 'RSAMDIO Root', null, '{}'),
  ('a0000000-0000-0000-0000-000000000002', 'district_admin', 'active', 'd0000000-0000-0000-0000-00000000000a', 'Admin A', null, '{}'),
  ('a0000000-0000-0000-0000-000000000003', 'district_admin', 'active', 'd0000000-0000-0000-0000-00000000000b', 'Admin B', null, '{}'),
  ('a0000000-0000-0000-0000-000000000004', 'user', 'active', 'd0000000-0000-0000-0000-00000000000a', 'User A1', 'Old Club', '{}'),
  ('a0000000-0000-0000-0000-000000000005', 'user', 'active', 'd0000000-0000-0000-0000-00000000000a', 'User A2', null, '{}'),
  ('a0000000-0000-0000-0000-000000000006', 'user', 'active', 'd0000000-0000-0000-0000-00000000000b', 'User B1', null, '{}'),
  ('a0000000-0000-0000-0000-000000000007', 'user', 'pending', 'd0000000-0000-0000-0000-00000000000c', 'Pending C', null, '{}');

-- =========================================================================
-- 1) A user cannot update their own live display_name/prefixes/club.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select throws_ok(
  $$ update public.profiles set display_name = 'Hacked Name' where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A user cannot change their own live display_name directly'
);

select throws_ok(
  $$ update public.profiles set club = 'Fake Club' where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A user cannot change their own live club directly'
);

select throws_ok(
  $$ update public.profiles set prefixes = array['PDG'] where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A user cannot change their own live prefixes directly'
);

-- =========================================================================
-- 2) A user CAN write their own pending_* fields.
-- =========================================================================
update public.profiles
set pending_display_name = 'New Name', pending_club = 'New Club', pending_prefixes = array['Rtr.'], pending_submitted_at = now()
where id = 'a0000000-0000-0000-0000-000000000004';

select is(
  (select pending_display_name from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'New Name',
  'A user can submit their own pending profile edit'
);
reset role;

-- =========================================================================
-- 3) A user cannot write another user's pending_* fields (RLS hides the
-- row entirely — zero rows match, no error, same as the cross-district
-- topic-approval pattern elsewhere in this suite).
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000005","role":"authenticated"}';

select lives_ok(
  $$ update public.profiles set pending_display_name = 'Sneaky'
     where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'Attempting to write another user''s pending fields does not error'
);
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';
select is(
  (select pending_display_name from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'New Name',
  'Another user''s pending-edit attempt left the target''s pending fields unchanged'
);
reset role;

-- =========================================================================
-- 4) A District Admin cannot approve an edit for a user outside their
-- district.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000003","role":"authenticated"}';

create temporary table t_cross_district_approve as
  select * from public.approve_profile_edit('a0000000-0000-0000-0000-000000000004');

select is((select ok from t_cross_district_approve), false, 'Cross-district admin cannot approve a profile edit');
select is((select reason from t_cross_district_approve), 'not_authorized', 'Cross-district approval reports not_authorized');
drop table t_cross_district_approve;
reset role;

-- =========================================================================
-- 5) A self-update of pending_club cannot smuggle a role/status change
-- through in the same statement.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select throws_ok(
  $$ update public.profiles
     set pending_club = 'Sneaky Club', role = 'rsamdio'
     where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A role change cannot ride along with a legitimate pending_club edit in the same statement'
);
reset role;

-- =========================================================================
-- 6) After approval, live fields match what was pending and pending
-- fields are cleared.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';

create temporary table t_approve as
  select * from public.approve_profile_edit('a0000000-0000-0000-0000-000000000004');
select is((select ok from t_approve), true, 'Same-district admin can approve the pending edit');
drop table t_approve;
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select is(
  (select display_name from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'New Name',
  'Live display_name matches the approved pending value'
);
select is(
  (select club from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'New Club',
  'Live club matches the approved pending value'
);
select is(
  (select pending_submitted_at from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  null,
  'pending_submitted_at is cleared after approval'
);
reset role;

-- =========================================================================
-- 7) blocked_attempts: RLS visibility, then clear_violation authorization.
-- Set up a live topic in District A and trigger a moderation block.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';
insert into public.topics (id, title, description, requested_by)
values ('b0000000-0000-0000-0000-000000000001', 'District A Topic', 'desc', 'a0000000-0000-0000-0000-000000000004');
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';
update public.topics set status = 'live' where id = 'b0000000-0000-0000-0000-000000000001';
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';
insert into public.messages (topic_id, sender_id, body)
values ('b0000000-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-000000000004', 'you are a testbadword honestly');
reset role;

-- District B admin (no relation to District A) must not see it.
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000003","role":"authenticated"}';
select is(
  (select count(*)::int from public.blocked_attempts where profile_id = 'a0000000-0000-0000-0000-000000000004'),
  0,
  'A District Admin cannot see blocked_attempts outside their own district'
);
reset role;

-- District A admin (same district as the offending user) can see it.
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';
select is(
  (select count(*)::int from public.blocked_attempts where profile_id = 'a0000000-0000-0000-0000-000000000004'),
  1,
  'A District Admin can see blocked_attempts for their own district'
);
reset role;

-- A normal user cannot read the table at all.
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000005","role":"authenticated"}';
select is(
  (select count(*)::int from public.blocked_attempts),
  0,
  'A normal user cannot read blocked_attempts at all'
);
reset role;

-- clear_violation is RSAMDIO-only — a District Admin (even the correct
-- district) must be rejected.
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';
create temporary table t_clear_by_admin as
  select * from public.clear_violation('a0000000-0000-0000-0000-000000000004', 'trying anyway');
select is((select ok from t_clear_by_admin), false, 'A District Admin cannot call clear_violation');
select is((select reason from t_clear_by_admin), 'not_authorized', 'clear_violation reports not_authorized for a District Admin');
drop table t_clear_by_admin;
reset role;

-- RSAMDIO can clear it.
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';
create temporary table t_clear_by_rsamdio as
  select * from public.clear_violation('a0000000-0000-0000-0000-000000000004', 'false positive');
select is((select ok from t_clear_by_rsamdio), true, 'RSAMDIO can call clear_violation');
drop table t_clear_by_rsamdio;

select is(
  (select violation_count from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  0,
  'violation_count is zeroed after clear_violation'
);
reset role;

-- =========================================================================
-- 8) RSAMDIO can approve an access request in a district with no admin
-- of its own yet (District C) — confirms the onboarding bootstrap path
-- (RSAMDIO creates district -> incoming admin requests access -> RSAMDIO
-- approves directly, with no existing district_admin required).
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';

update public.profiles set status = 'active' where id = 'a0000000-0000-0000-0000-000000000007';
select is(
  (select status from public.profiles where id = 'a0000000-0000-0000-0000-000000000007'),
  'active',
  'RSAMDIO can approve a pending user in a brand-new district with no admin yet'
);

update public.profiles set role = 'district_admin' where id = 'a0000000-0000-0000-0000-000000000007';
select is(
  (select role from public.profiles where id = 'a0000000-0000-0000-0000-000000000007'),
  'district_admin',
  'RSAMDIO can promote that same user to district_admin of the new district'
);
reset role;

select * from finish();
rollback;
