-- pgTAP coverage for approve_access_request/reject_access_request/
-- assign_district_admin (00000000000022, activation fix in 00000000000023).
-- Run with: supabase db reset && supabase test db

begin;
select plan(20);

insert into auth.users (id, email) values
  ('a0000000-0000-0000-0000-000000000001', 'rsamdio@test.local'),
  ('a0000000-0000-0000-0000-000000000002', 'admin.a@test.local'),
  ('a0000000-0000-0000-0000-000000000003', 'admin.b@test.local'),
  ('a0000000-0000-0000-0000-000000000004', 'pending.a1@test.local'),
  ('a0000000-0000-0000-0000-000000000005', 'pending.a2@test.local'),
  ('a0000000-0000-0000-0000-000000000006', 'plain.user@test.local'),
  ('a0000000-0000-0000-0000-000000000007', 'promote.me@test.local'),
  ('a0000000-0000-0000-0000-000000000008', 'rejected.promote@test.local');

insert into public.districts (id, name) values
  ('d0000000-0000-0000-0000-00000000000a', 'District A'),
  ('d0000000-0000-0000-0000-00000000000b', 'District B');

insert into public.profiles (id, role, status, district_id, email) values
  ('a0000000-0000-0000-0000-000000000001', 'rsamdio', 'active', null, 'rsamdio@test.local'),
  ('a0000000-0000-0000-0000-000000000002', 'district_admin', 'active', 'd0000000-0000-0000-0000-00000000000a', 'admin.a@test.local'),
  ('a0000000-0000-0000-0000-000000000003', 'district_admin', 'active', 'd0000000-0000-0000-0000-00000000000b', 'admin.b@test.local'),
  ('a0000000-0000-0000-0000-000000000004', 'user', 'pending', 'd0000000-0000-0000-0000-00000000000a', 'pending.a1@test.local'),
  ('a0000000-0000-0000-0000-000000000005', 'user', 'pending', 'd0000000-0000-0000-0000-00000000000a', 'pending.a2@test.local'),
  ('a0000000-0000-0000-0000-000000000006', 'user', 'active', 'd0000000-0000-0000-0000-00000000000a', 'plain.user@test.local'),
  ('a0000000-0000-0000-0000-000000000007', 'user', 'active', 'd0000000-0000-0000-0000-00000000000a', 'promote.me@test.local'),
  ('a0000000-0000-0000-0000-000000000008', 'user', 'rejected', 'd0000000-0000-0000-0000-00000000000a', 'rejected.promote@test.local');

-- =========================================================================
-- 1) District B admin cannot approve District A's pending user.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000003","role":"authenticated"}';

create temporary table t1 as select * from public.approve_access_request('a0000000-0000-0000-0000-000000000004');
select is((select ok from t1), false, 'Cross-district admin cannot approve');
select is((select reason from t1), 'not_authorized', 'Cross-district approve reports not_authorized');
drop table t1;
reset role;

select is(
  (select status from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'pending',
  'Target status unchanged after cross-district approval attempt'
);

-- =========================================================================
-- 2) A plain user cannot approve anyone.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000006","role":"authenticated"}';
create temporary table t2 as select * from public.approve_access_request('a0000000-0000-0000-0000-000000000004');
select is((select ok from t2), false, 'A plain user cannot approve an access request');
select is((select reason from t2), 'not_authorized', 'Plain-user approve reports not_authorized');
drop table t2;
reset role;

-- =========================================================================
-- 3) The correct district admin CAN approve, and it's audit-logged.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';
create temporary table t3 as select * from public.approve_access_request('a0000000-0000-0000-0000-000000000004');
select is((select ok from t3), true, 'Same-district admin can approve');
drop table t3;
reset role;

select is(
  (select status from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'active',
  'Approved profile status is now active'
);
select is(
  (select count(*)::int from public.audit_log where action = 'approve_access_request' and target_id = 'a0000000-0000-0000-0000-000000000004'),
  1,
  'approve_access_request wrote an audit_log entry'
);

-- =========================================================================
-- 4) Re-approving an already-active profile is a no-op with not_pending.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';
create temporary table t4 as select * from public.approve_access_request('a0000000-0000-0000-0000-000000000004');
select is((select ok from t4), false, 'Re-approving an already-active profile fails');
select is((select reason from t4), 'not_pending', 'Re-approval reports not_pending');
drop table t4;

-- =========================================================================
-- 5) The same admin can reject a different pending user in their district.
-- =========================================================================
create temporary table t5 as select * from public.reject_access_request('a0000000-0000-0000-0000-000000000005', 'incomplete info');
select is((select ok from t5), true, 'Same-district admin can reject');
drop table t5;
reset role;

select is(
  (select status from public.profiles where id = 'a0000000-0000-0000-0000-000000000005'),
  'rejected',
  'Rejected profile status is now rejected'
);

-- =========================================================================
-- 6) assign_district_admin is RSAMDIO-only.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';
create temporary table t6 as select * from public.assign_district_admin('d0000000-0000-0000-0000-00000000000b', 'promote.me@test.local');
select is((select ok from t6), false, 'A District Admin cannot call assign_district_admin');
drop table t6;
reset role;

-- =========================================================================
-- 7) RSAMDIO can promote an existing member by email; unknown email fails
-- cleanly instead of inventing an invitation.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';

create temporary table t7 as select * from public.assign_district_admin('d0000000-0000-0000-0000-00000000000b', 'promote.me@test.local');
select is((select ok from t7), true, 'RSAMDIO can promote an existing member by email');
drop table t7;

create temporary table t8 as select * from public.assign_district_admin('d0000000-0000-0000-0000-00000000000a', 'nobody@test.local');
select is((select reason from t8), 'no_account', 'Unknown email returns no_account, not an invented invitation');
drop table t8;

-- =========================================================================
-- 8) Assigning a REJECTED user as district admin also activates them —
-- otherwise requireActiveUser() in auth-guard.js would keep bouncing them
-- to pending-review.html despite the console showing them as assigned.
-- =========================================================================
create temporary table t9 as select * from public.assign_district_admin('d0000000-0000-0000-0000-00000000000b', 'rejected.promote@test.local');
select is((select ok from t9), true, 'RSAMDIO can promote a previously-rejected member');
drop table t9;
reset role;

select is(
  (select role from public.profiles where id = 'a0000000-0000-0000-0000-000000000008'),
  'district_admin',
  'Promoted rejected user now has the district_admin role'
);
select is(
  (select status from public.profiles where id = 'a0000000-0000-0000-0000-000000000008'),
  'active',
  'Promoted rejected user is now active, not stuck as rejected'
);
select is(
  (select district_id from public.profiles where id = 'a0000000-0000-0000-0000-000000000008'),
  'd0000000-0000-0000-0000-00000000000b'::uuid,
  'Promoted rejected user is assigned to the right district'
);
select is(
  (select (metadata->>'activated')::boolean from public.audit_log
   where action = 'assign_district_admin' and target_id = 'a0000000-0000-0000-0000-000000000008'),
  true,
  'assign_district_admin audit_log entry records the activation'
);

select * from finish();
rollback;
