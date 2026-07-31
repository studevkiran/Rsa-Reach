-- pgTAP coverage for the reactions, points_ledger, and topic_proposals
-- security requirements (SPEC.md PHASE 2: REACTIONS / POINTS AND
-- LEADERBOARD SCORING / TOPIC PROPOSALS AND VOTING).
--
-- Run with: supabase db reset && supabase test db

begin;
select plan(16);

-- =========================================================================
-- Fixtures
-- =========================================================================
insert into auth.users (id, email) values
  ('b0000000-0000-0000-0000-000000000001', 'ppa1@test.local'),
  ('b0000000-0000-0000-0000-000000000002', 'ppa2@test.local'),
  ('b0000000-0000-0000-0000-000000000003', 'ppa-admin@test.local'),
  ('b0000000-0000-0000-0000-000000000004', 'ppa-suspended@test.local');

insert into public.districts (id, name) values
  ('c0000000-0000-0000-0000-0000000000d1', 'PPA District');

insert into public.profiles (id, role, status, district_id) values
  ('b0000000-0000-0000-0000-000000000001', 'user', 'active', 'c0000000-0000-0000-0000-0000000000d1'),
  ('b0000000-0000-0000-0000-000000000002', 'user', 'active', 'c0000000-0000-0000-0000-0000000000d1'),
  ('b0000000-0000-0000-0000-000000000003', 'district_admin', 'active', 'c0000000-0000-0000-0000-0000000000d1'),
  ('b0000000-0000-0000-0000-000000000004', 'user', 'suspended', 'c0000000-0000-0000-0000-0000000000d1');

insert into public.topics (id, title, requested_by, status, approved_by, approved_at, expires_at)
values ('c1000000-0000-0000-0000-000000000001', 'PPA Topic', 'b0000000-0000-0000-0000-000000000001',
        'live', 'b0000000-0000-0000-0000-000000000003', now(), now() + interval '48 hours');

set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000001","role":"authenticated"}';
insert into public.messages (id, topic_id, sender_id, body)
values ('c2000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001',
        'b0000000-0000-0000-0000-000000000001', 'first message');
insert into public.messages (id, topic_id, sender_id, body)
values ('c2000000-0000-0000-0000-000000000002', 'c1000000-0000-0000-0000-000000000001',
        'b0000000-0000-0000-0000-000000000001', 'a second message in the same topic');
insert into public.messages (id, topic_id, sender_id, body)
values ('c2000000-0000-0000-0000-000000000003', 'c1000000-0000-0000-0000-000000000001',
        'b0000000-0000-0000-0000-000000000001', 'a third message in the same topic');
reset role;

-- =========================================================================
-- 1) Client role cannot insert into points_ledger.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select throws_ok(
  $$ insert into public.points_ledger (profile_id, reason_code, points, reference)
     values ('b0000000-0000-0000-0000-000000000001', 'correction', 1000, gen_random_uuid()) $$,
  'permission denied for table points_ledger',
  'An ordinary authenticated client cannot INSERT into points_ledger (no grant at all, not even RLS-gated)'
);
reset role;

-- Even RSAMDIO, via a raw table insert (not the award_points() function),
-- cannot write to points_ledger.
insert into auth.users (id, email) values ('b0000000-0000-0000-0000-000000000009', 'ppa-rsamdio@test.local');
insert into public.profiles (id, role, status, district_id) values
  ('b0000000-0000-0000-0000-000000000009', 'rsamdio', 'active', null);

set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000009","role":"authenticated"}';

select throws_ok(
  $$ insert into public.points_ledger (profile_id, reason_code, points, reference)
     values ('b0000000-0000-0000-0000-000000000001', 'correction', 1000, gen_random_uuid()) $$,
  'permission denied for table points_ledger',
  'RSAMDIO cannot INSERT into points_ledger via a raw table insert either — only award_points() may write'
);
reset role;

-- =========================================================================
-- 2) UPDATE and DELETE on points_ledger rejected for every role,
-- including RSAMDIO — append-only, no exceptions. Run as rsamdio
-- specifically (not the bare connecting role, which is the table owner
-- and would bypass grants entirely) so this actually exercises the grant
-- boundary rather than trivially passing.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000009","role":"authenticated"}';

select throws_ok(
  $$ update public.points_ledger set points = 999
     where profile_id = 'b0000000-0000-0000-0000-000000000001' $$,
  'permission denied for table points_ledger',
  'UPDATE on points_ledger is rejected for RSAMDIO too (no grant exists at all)'
);

select throws_ok(
  $$ delete from public.points_ledger where profile_id = 'b0000000-0000-0000-0000-000000000001' $$,
  'permission denied for table points_ledger',
  'DELETE on points_ledger is rejected for RSAMDIO too'
);
reset role;

-- =========================================================================
-- 3) Same action cannot be awarded twice: two messages in the same topic
-- from the same user still yield exactly one +10 participation row.
-- =========================================================================
select is(
  (select count(*)::int from public.points_ledger
   where profile_id = 'b0000000-0000-0000-0000-000000000001'
     and reason_code = 'topic_participation'
     and reference = 'c1000000-0000-0000-0000-000000000001'),
  1,
  'Two messages in the same topic still award topic_participation exactly once'
);

select is(
  (select points_total from public.profiles where id = 'b0000000-0000-0000-0000-000000000001'),
  10,
  'Cached points_total reflects the single +10 award, not 20'
);

-- =========================================================================
-- 4) A user cannot send a reaction as another user.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000001","role":"authenticated"}';

select throws_ok(
  $$ insert into public.reactions (message_id, reactor_id, reaction_type)
     values ('c2000000-0000-0000-0000-000000000001', 'b0000000-0000-0000-0000-000000000002', 'spark') $$,
  'Cannot react on behalf of another user',
  'A user cannot forge reactor_id to react as someone else'
);
reset role;

-- =========================================================================
-- 5) The (N+1)th reaction inside the rate window is rejected. Lower the
-- config value so this is deterministic without a real 60s wait.
-- =========================================================================
update public.config set value = '{"value": 2}'::jsonb where key = 'reaction_rate_limit_per_minute';

set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000002","role":"authenticated"}';

select lives_ok(
  $$ insert into public.reactions (message_id, reactor_id, reaction_type)
     values ('c2000000-0000-0000-0000-000000000001', 'b0000000-0000-0000-0000-000000000002', 'spark') $$,
  'Reaction 1 of 2 (within the lowered limit) succeeds'
);

select lives_ok(
  $$ insert into public.reactions (message_id, reactor_id, reaction_type)
     values ('c2000000-0000-0000-0000-000000000002', 'b0000000-0000-0000-0000-000000000002', 'spark') $$,
  'Reaction 2 of 2 (at the lowered limit) succeeds'
);

select throws_ok(
  $$ insert into public.reactions (message_id, reactor_id, reaction_type)
     values ('c2000000-0000-0000-0000-000000000003', 'b0000000-0000-0000-0000-000000000002', 'spark') $$,
  'Rate limit exceeded: slow down before reacting again',
  'The 3rd reaction from the same user inside the same 60s window is rejected, even on a different message'
);
reset role;

-- =========================================================================
-- 6) A suspended user cannot react, vote, or earn points.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000004","role":"authenticated"}';

select throws_ok(
  $$ insert into public.reactions (message_id, reactor_id, reaction_type)
     values ('c2000000-0000-0000-0000-000000000001', 'b0000000-0000-0000-0000-000000000004', 'spark') $$,
  'Only active users may react',
  'A suspended user cannot react'
);

select throws_ok(
  $$ insert into public.topic_proposal_votes (proposal_id, voter_id)
     values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000004') $$,
  'new row violates row-level security policy for table "topic_proposal_votes"',
  'A suspended user cannot vote'
);
reset role;

-- award_points() itself refuses to pay out to a non-active profile, as an
-- independent second layer beneath the RLS/trigger checks above (belt
-- and suspenders: even if some future code path called it directly for
-- a suspended user, points stay frozen).
select app_private.award_points(
  'b0000000-0000-0000-0000-000000000004', 'topic_participation', 10, gen_random_uuid()
);

select is(
  (select count(*)::int from public.points_ledger where profile_id = 'b0000000-0000-0000-0000-000000000004'),
  0,
  'award_points() pays nothing for a suspended profile — points are frozen, not just unreachable via the client'
);

-- =========================================================================
-- 7) A user cannot exceed the pending-proposal cap. Lower the config
-- value so this is deterministic without creating 3+ real proposals.
-- =========================================================================
update public.config set value = '{"value": 2}'::jsonb where key = 'max_pending_proposals_per_user';

set local role authenticated;
set local request.jwt.claims = '{"sub":"b0000000-0000-0000-0000-000000000003","role":"authenticated"}';

select lives_ok(
  $$ insert into public.topic_proposals (title, submitted_by, status)
     values ('Proposal 1', 'b0000000-0000-0000-0000-000000000003', 'under_review') $$,
  'Proposal 1 of 2 (within the lowered cap) succeeds'
);

select lives_ok(
  $$ insert into public.topic_proposals (title, submitted_by, status)
     values ('Proposal 2', 'b0000000-0000-0000-0000-000000000003', 'under_review') $$,
  'Proposal 2 of 2 (at the lowered cap) succeeds'
);

select throws_ok(
  $$ insert into public.topic_proposals (title, submitted_by, status)
     values ('Proposal 3', 'b0000000-0000-0000-0000-000000000003', 'under_review') $$,
  'You already have 2 pending proposals (max 2)',
  'A 3rd concurrent pending proposal from the same submitter is rejected'
);
reset role;

select * from finish();
rollback;
