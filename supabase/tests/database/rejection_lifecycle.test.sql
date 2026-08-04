-- pgTAP coverage for 00000000000024: assign_district_admin's stale-data
-- backfill/status-activation audit, and the new resubmit_access_request()
-- re-request lifecycle (rejection_count, rejected_at, cooldown).
-- Run with: supabase db reset && supabase test db

begin;
select plan(14);

insert into auth.users (id, email) values
  ('b0000000-0000-0000-0000-000000000001', 'rsamdio2@test.local'),
  ('b0000000-0000-0000-0000-000000000002', 'rejected.user@test.local'),
  ('b0000000-0000-0000-0000-000000000004', 'cooldown.user@test.local');

insert into public.districts (id, name) values
  ('e0000000-0000-0000-0000-00000000000a', 'District X'),
  ('e0000000-0000-0000-0000-00000000000b', 'District Y');

insert into public.profiles (id, role, status, district_id, email, rejection_count) values
  ('b0000000-0000-0000-0000-000000000001', 'rsamdio', 'active', null, 'rsamdio2@test.local', 0),
  ('b0000000-0000-0000-0000-000000000002', 'user', 'rejected', 'e0000000-0000-0000-0000-00000000000a', 'rejected.user@test.local', 1),
  ('b0000000-0000-0000-0000-000000000004', 'user', 'rejected', 'e0000000-0000-0000-0000-00000000000a', 'cooldown.user@test.local', 1);

-- Backdate cooldown.user's rejection so it's well outside the cooldown,
-- and rejected.user's so it's well inside it — same fixture reused below.
update public.profiles set rejected_at = now() - interval '2 hours' where id = 'b0000000-0000-0000-0000-000000000002';
update public.profiles set rejected_at = now() - interval '48 hours' where id = 'b0000000-0000-0000-0000-000000000004';

-- =========================================================================
-- 1) A rejected user can move themselves back to pending via a new
-- request, to a DIFFERENT district than the one they were rejected from.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000004","role":"authenticated"}';

create temporary table t1 as select * from public.resubmit_access_request('e0000000-0000-0000-0000-00000000000b');
select is((select ok from t1), true, 'A rejected user outside the cooldown can resubmit');
drop table t1;
reset role;

select is(
  (select status from public.profiles where id = 'b0000000-0000-0000-0000-000000000004'),
  'pending',
  'Resubmission moves status back to pending'
);
select is(
  (select district_id from public.profiles where id = 'b0000000-0000-0000-0000-000000000004'),
  'e0000000-0000-0000-0000-00000000000b'::uuid,
  'Resubmission updates district_id to the newly-chosen district'
);
select is(
  (select rejection_count from public.profiles where id = 'b0000000-0000-0000-0000-000000000004'),
  1,
  'Resubmitting does not itself change rejection_count (only reject does)'
);
select is(
  (select count(*)::int from public.audit_log where action = 'resubmit_access_request' and target_id = 'b0000000-0000-0000-0000-000000000004'),
  1,
  'resubmit_access_request wrote an audit_log entry'
);

-- =========================================================================
-- 2) A rejected user CANNOT re-request within the cooldown window.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000002","role":"authenticated"}';

create temporary table t2 as select * from public.resubmit_access_request('e0000000-0000-0000-0000-00000000000a');
select is((select ok from t2), false, 'A rejected user inside the cooldown window cannot resubmit');
select is((select reason from t2), 'cooldown_active', 'Cooldown-blocked resubmit reports cooldown_active');
drop table t2;

select is(
  (select status from public.profiles where id = 'b0000000-0000-0000-0000-000000000002'),
  'rejected',
  'Status is unchanged after a cooldown-blocked resubmit attempt'
);

-- =========================================================================
-- 3) A rejected user cannot set their own status to 'active' directly —
-- resubmission only ever lands them back at 'pending', never bypasses
-- review entirely.
-- =========================================================================
select throws_ok(
  $$ update public.profiles set status = 'active' where id = 'b0000000-0000-0000-0000-000000000002' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A rejected user cannot self-activate via a direct UPDATE'
);
reset role;

-- =========================================================================
-- 4) rejection_count increments correctly across multiple reject cycles
-- (approve the resubmitted District Y request from #1, then reject them
-- again, then resubmit and reject once more).
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000001","role":"authenticated"}';
create temporary table t4a as select * from public.reject_access_request('b0000000-0000-0000-0000-000000000004', 'second look, still no');
select is((select ok from t4a), true, 'RSAMDIO can reject the resubmitted request');
drop table t4a;
reset role;

select is(
  (select rejection_count from public.profiles where id = 'b0000000-0000-0000-0000-000000000004'),
  2,
  'rejection_count is 2 after a second reject cycle'
);

update public.profiles set rejected_at = now() - interval '48 hours' where id = 'b0000000-0000-0000-0000-000000000004';

set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000004","role":"authenticated"}';
create temporary table t4b as select * from public.resubmit_access_request('e0000000-0000-0000-0000-00000000000a');
select is((select ok from t4b), true, 'Third-cycle resubmit succeeds once outside the cooldown again');
drop table t4b;
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000001","role":"authenticated"}';
create temporary table t4c as select * from public.reject_access_request('b0000000-0000-0000-0000-000000000004', 'third time, no');
select is((select ok from t4c), true, 'RSAMDIO can reject the third-cycle request');
drop table t4c;
reset role;

select is(
  (select rejection_count from public.profiles where id = 'b0000000-0000-0000-0000-000000000004'),
  3,
  'rejection_count is 3 after a third reject cycle'
);

select * from finish();
rollback;
