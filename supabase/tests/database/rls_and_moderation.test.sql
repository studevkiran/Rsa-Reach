-- pgTAP coverage for the RLS boundary and the moderation trigger.
-- Run with: supabase db reset && supabase test db
--
-- Each `set local role authenticated; set local request.jwt.claims = ...;`
-- pair simulates the PostgREST context for a specific signed-in user for
-- the statements that follow, exactly like auth.uid() sees it in
-- production. Fixture rows are inserted while still connected as the
-- migration role (postgres) via plain INSERTs, which never fire the
-- UPDATE-only guard triggers, so no special bypass is needed for them.

begin;
select plan(21);

-- =========================================================================
-- Fixtures: two districts, one RSAMDIO, one admin per district, three
-- users (two active in district A, one still pending).
-- =========================================================================
insert into auth.users (id, email) values
  ('a0000000-0000-0000-0000-000000000001', 'rsamdio@test.local'),
  ('a0000000-0000-0000-0000-000000000002', 'admin.a@test.local'),
  ('a0000000-0000-0000-0000-000000000003', 'admin.b@test.local'),
  ('a0000000-0000-0000-0000-000000000004', 'user.a1@test.local'),
  ('a0000000-0000-0000-0000-000000000005', 'user.a2@test.local'),
  ('a0000000-0000-0000-0000-000000000006', 'pending.user@test.local');

insert into public.districts (id, name) values
  ('d0000000-0000-0000-0000-00000000000a', 'District A'),
  ('d0000000-0000-0000-0000-00000000000b', 'District B');

insert into public.profiles (id, role, status, district_id) values
  ('a0000000-0000-0000-0000-000000000001', 'rsamdio', 'active', null),
  ('a0000000-0000-0000-0000-000000000002', 'district_admin', 'active', 'd0000000-0000-0000-0000-00000000000a'),
  ('a0000000-0000-0000-0000-000000000003', 'district_admin', 'active', 'd0000000-0000-0000-0000-00000000000b'),
  ('a0000000-0000-0000-0000-000000000004', 'user', 'active', 'd0000000-0000-0000-0000-00000000000a'),
  ('a0000000-0000-0000-0000-000000000005', 'user', 'active', 'd0000000-0000-0000-0000-00000000000a'),
  ('a0000000-0000-0000-0000-000000000006', 'user', 'pending', 'd0000000-0000-0000-0000-00000000000a');

-- A pending topic requested by the district-A user, for the cross-district
-- approval test.
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';
insert into public.topics (id, title, description, requested_by)
values ('b0000000-0000-0000-0000-000000000001', 'District A Topic', 'desc', 'a0000000-0000-0000-0000-000000000004');
reset role;

-- An already-expired live topic (inserted directly as postgres, bypassing
-- the approval trigger, so expires_at can be set in the past for the
-- visibility test).
insert into public.topics
  (id, title, requested_by, status, approved_by, approved_at, expires_at)
values
  ('b0000000-0000-0000-0000-000000000002', 'Expired Topic', 'a0000000-0000-0000-0000-000000000004',
   'live', 'a0000000-0000-0000-0000-000000000002', now() - interval '50 hours', now() - interval '2 hours');

-- =========================================================================
-- 1) Cross-district admin approval attempt (IDOR) must fail.
-- District B's admin tries to approve District A's pending topic.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000003","role":"authenticated"}';

-- RLS hides the row from an out-of-district admin entirely (USING clause
-- excludes it), so the UPDATE silently matches zero rows rather than
-- raising an exception — that's correct Postgres/RLS behavior, distinct
-- from a WITH CHECK violation on a row you can see but can't write.
select lives_ok(
  $$ update public.topics set status = 'live'
     where id = 'b0000000-0000-0000-0000-000000000001' $$,
  'Cross-district admin''s update does not error (RLS just hides the row, matching zero)'
);
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';
select is(
  (select status from public.topics where id = 'b0000000-0000-0000-0000-000000000001'),
  'pending',
  'Topic status is unchanged after the cross-district admin''s update attempt (verified via RSAMDIO)'
);
reset role;

-- Sanity: the *correct* district admin CAN approve it, and expires_at is
-- set to a fixed 48h window (not client-suppliable).
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000002","role":"authenticated"}';

update public.topics set status = 'live'
where id = 'b0000000-0000-0000-0000-000000000001';

select ok(
  (select expires_at from public.topics where id = 'b0000000-0000-0000-0000-000000000001')
    between now() + interval '47 hours 55 minutes' and now() + interval '48 hours 5 minutes',
  'Same-district admin approval sets a fixed ~48h expiry'
);
reset role;

-- =========================================================================
-- 2) Self role escalation must fail.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select throws_ok(
  $$ update public.profiles set role = 'rsamdio' where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A user cannot escalate their own role'
);

select throws_ok(
  $$ update public.profiles set status = 'suspended' where id = 'a0000000-0000-0000-0000-000000000004' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'A user cannot change their own status'
);

select is(
  (select role from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  'user',
  'Role is unchanged after the rejected self-escalation attempt'
);
reset role;

-- =========================================================================
-- 3) Non-admin denylist write must fail.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select throws_ok(
  $$ insert into public.denylist (term) values ('sneakyword') $$,
  'new row violates row-level security policy for table "denylist"',
  'A non-admin cannot write to the denylist'
);
reset role;

-- =========================================================================
-- 4) Expired-topic read: hidden from a normal active user, visible to
-- RSAMDIO. Enforced live from expires_at, not a housekeeping flag.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000005","role":"authenticated"}';

select is(
  (select count(*)::int from public.topics where id = 'b0000000-0000-0000-0000-000000000002'),
  0,
  'A normal active user cannot see an expired topic'
);
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select is(
  (select count(*)::int from public.topics where id = 'b0000000-0000-0000-0000-000000000002'),
  1,
  'RSAMDIO can still see an expired topic'
);
reset role;

-- =========================================================================
-- 5) Blocked-term insert: no message row is created, and it no longer
-- raises — a BEFORE INSERT trigger returning NULL skips the row while
-- keeping the transaction alive, which is what lets the violation
-- counter update below live in the very same transaction (no
-- autonomous/cross-connection trick, and it behaves identically on a
-- hosted Supabase project). First prove the raw table-insert path (what
-- "clients call PostgREST directly" actually hits) behaves that way,
-- then prove post_message() turns that silent skip into a legible
-- {ok:false, reason:'blocked_content'} response.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select is(
  (select violation_count from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  0,
  'Violation count starts at zero'
);

select lives_ok(
  $$ insert into public.messages (topic_id, sender_id, body)
     values ('b0000000-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-000000000004',
             'you are a testbadword honestly') $$,
  'A direct table insert of a denylisted message does not error'
);

select is(
  (select count(*)::int from public.messages where topic_id = 'b0000000-0000-0000-0000-000000000001'),
  0,
  'No message row was persisted for the blocked direct insert'
);

select is(
  (select violation_count from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  1,
  'Violation count incremented in the same transaction as the skipped insert'
);

create temporary table t_post_message_result as
  select * from public.post_message(
    'b0000000-0000-0000-0000-000000000001',
    'you are a testbadword honestly'
  );

select is(
  (select ok from t_post_message_result),
  false,
  'post_message() reports ok = false for a blocked message'
);

select is(
  (select reason from t_post_message_result),
  'blocked_content',
  'post_message() reports a specific blocked_content reason'
);

drop table t_post_message_result;

select is(
  (select violation_count from public.profiles where id = 'a0000000-0000-0000-0000-000000000004'),
  2,
  'Violation count increments again for the second blocked attempt via post_message()'
);
reset role;

-- =========================================================================
-- 6) Unapproved (pending) user attempting any action must fail.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000006","role":"authenticated"}';

select throws_ok(
  $$ insert into public.topics (title, requested_by)
     values ('Should not be allowed', 'a0000000-0000-0000-0000-000000000006') $$,
  'new row violates row-level security policy for table "topics"',
  'A pending user cannot request a topic'
);

select throws_ok(
  $$ insert into public.messages (topic_id, sender_id, body)
     values ('b0000000-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-000000000006', 'hello there') $$,
  'Only active users may post messages',
  'A pending user cannot post a message, even to a live topic'
);
reset role;

-- =========================================================================
-- 7) A plain member cannot read another user's role (or any other column)
-- via a direct SELECT on profiles — this is the actual security boundary
-- behind live-chat.html showing no role badge. The UI not rendering one
-- is cosmetic; what actually stops someone with devtools from mapping
-- sender ids to roles in one REST call
-- (`profiles?select=id,role`) is profiles_select
-- (00000000000004_rls_policies.sql) restricting SELECT to self / rsamdio
-- / same-district active district_admin.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"a0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select is(
  (select count(*)::int from public.profiles where id = 'a0000000-0000-0000-0000-000000000005'),
  0,
  'A plain member cannot see another active member''s row at all (role included), even in their own district'
);
select is(
  (select count(*)::int from public.profiles where id = 'a0000000-0000-0000-0000-000000000002'),
  0,
  'A plain member cannot see their own district admin''s row either'
);
select is(
  (select count(*)::int from public.profiles),
  1,
  'An unfiltered SELECT on profiles (the exact shape of profiles?select=id,role) returns only the caller''s own row'
);
reset role;

select * from finish();
rollback;
