-- Confirms the internal-write trust signal (current_user = 'postgres',
-- checked in app_private.enforce_profile_changes / enforce_topic_changes)
-- cannot be forged by an ordinary authenticated client. This replaced an
-- earlier, genuinely forgeable design that trusted a session GUC
-- (set_config('app.moderation_internal_write', 'on', true)) — any role,
-- including 'authenticated', can freely call set_config on a custom GUC,
-- so that was never a real security boundary. current_user is: an
-- authenticated PostgREST client cannot SET ROLE postgres (no
-- membership), so current_user only reads 'postgres' inside these
-- triggers when the statement genuinely originated from a SECURITY
-- DEFINER function owned by postgres (app_private.moderate_message) or a
-- pg_cron job (which runs natively as postgres) — never from a client.
--
-- Run with: supabase db reset && supabase test db

begin;
select plan(12);

insert into auth.users (id, email) values
  ('d0000000-0000-0000-0000-000000000001', 'forger@test.local'),
  ('d0000000-0000-0000-0000-000000000002', 'topic-owner@test.local'),
  ('d0000000-0000-0000-0000-000000000003', 'rejected-forger@test.local');

insert into public.districts (id, name) values
  ('d0000000-0000-0000-0000-0000000000d1', 'Forgery Test District');

insert into public.profiles (id, role, status, district_id) values
  ('d0000000-0000-0000-0000-000000000001', 'user', 'active', 'd0000000-0000-0000-0000-0000000000d1'),
  ('d0000000-0000-0000-0000-000000000002', 'user', 'active', 'd0000000-0000-0000-0000-0000000000d1'),
  ('d0000000-0000-0000-0000-000000000003', 'user', 'rejected', 'd0000000-0000-0000-0000-0000000000d1');

-- A live topic owned by someone other than the attacker, so the
-- "requester updating their own topic" branch can't muddy the result.
insert into public.topics (id, title, requested_by, status, approved_by, approved_at, expires_at)
values ('d1000000-0000-0000-0000-000000000001', 'Someone Else''s Topic', 'd0000000-0000-0000-0000-000000000002',
        'live', 'd0000000-0000-0000-0000-000000000002', now(), now() + interval '48 hours');

-- =========================================================================
-- 1) Forging app.moderation_internal_write does not unlock role escalation.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"d0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select is(
  set_config('app.moderation_internal_write', 'on', true),
  'on',
  'An ordinary authenticated client can indeed call set_config() on the (now-unused) GUC'
);

select throws_ok(
  $$ update public.profiles set role = 'rsamdio' where id = 'd0000000-0000-0000-0000-000000000001' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'Forging the moderation-internal-write GUC does not unlock self role escalation'
);

-- =========================================================================
-- 2) ...nor self-approval / self-unsuspension via status.
-- =========================================================================
select throws_ok(
  $$ update public.profiles set status = 'suspended' where id = 'd0000000-0000-0000-0000-000000000001' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'Forging the moderation-internal-write GUC does not unlock self status changes'
);
reset role;

-- =========================================================================
-- 3) Forging app.topics_internal_write does not unlock a housekeeping_expired
-- write on someone else's topic. RLS's USING clause on topics_update
-- already excludes this row for a plain non-owner/non-admin user, so the
-- UPDATE silently matches zero rows (same "RLS just hides it" behavior
-- as the cross-district admin case in rls_and_moderation.test.sql) —
-- the trigger's own "Not authorized" branch is never even reached here;
-- what matters is that the row is provably unchanged either way.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"d0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select is(
  set_config('app.topics_internal_write', 'on', true),
  'on',
  'An ordinary authenticated client can indeed call set_config() on the (now-unused) GUC'
);

select lives_ok(
  $$ update public.topics set housekeeping_expired = true
     where id = 'd1000000-0000-0000-0000-000000000001' $$,
  'The update on another user''s topic does not error (RLS just hides the row, matching zero)'
);
reset role;

select is(
  (select housekeeping_expired from public.topics where id = 'd1000000-0000-0000-0000-000000000001'),
  false,
  'Forging the topics-internal-write GUC does not unlock writing another user''s topic (verified unchanged)'
);

-- =========================================================================
-- 4) Even the topic's own requester cannot flip housekeeping_expired —
-- it's reserved for the postgres-run housekeeping job specifically, not
-- "anyone who can otherwise touch this row".
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"d0000000-0000-0000-0000-000000000002","role":"authenticated"}';

select throws_ok(
  $$ update public.topics set housekeeping_expired = true
     where id = 'd1000000-0000-0000-0000-000000000001' $$,
  'housekeeping_expired may only be changed by the internal housekeeping job',
  'A topic''s own requester cannot flip housekeeping_expired either'
);
reset role;

-- =========================================================================
-- 5) Forging app.internal_write_purpose = 'assign_district_admin' does not
-- unlock self role/district escalation. That GUC only means anything
-- inside the current_user = 'postgres' branch — an ordinary authenticated
-- client can set it to whatever it wants, but can never make
-- current_user read 'postgres' to go with it, so this must still hit the
-- same self-branch restriction as any other role/district write attempt.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"d0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select is(
  set_config('app.internal_write_purpose', 'assign_district_admin', true),
  'assign_district_admin',
  'An ordinary authenticated client can indeed call set_config() on the (paired-signal) GUC'
);

select throws_ok(
  $$ update public.profiles set role = 'district_admin', district_id = 'd0000000-0000-0000-0000-0000000000d1'
     where id = 'd0000000-0000-0000-0000-000000000001' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'Forging the assign_district_admin write-purpose GUC does not unlock self role/district escalation'
);
reset role;

-- =========================================================================
-- 6) Forging app.internal_write_purpose = 'resubmit_access_request' does
-- not let a rejected user self-activate (or self-approve) via a direct
-- UPDATE — same reasoning as #5: the GUC only means anything paired with
-- current_user = 'postgres', which an ordinary client can never fake.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"d0000000-0000-0000-0000-000000000003","role":"authenticated"}';

select is(
  set_config('app.internal_write_purpose', 'resubmit_access_request', true),
  'resubmit_access_request',
  'An ordinary authenticated client can indeed call set_config() on the (paired-signal) GUC'
);

select throws_ok(
  $$ update public.profiles set status = 'pending' where id = 'd0000000-0000-0000-0000-000000000003' $$,
  'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead',
  'Forging the resubmit-access-request write-purpose GUC does not unlock a self-service status change'
);
reset role;

select is(
  (select status from public.profiles where id = 'd0000000-0000-0000-0000-000000000003'),
  'rejected',
  'Forging the resubmit-access-request GUC leaves the profile unchanged'
);

select * from finish();
rollback;
