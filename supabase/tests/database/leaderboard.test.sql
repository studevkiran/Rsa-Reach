-- pgTAP coverage for get_leaderboard()'s admin exclusion
-- (00000000000025_leaderboard_excludes_admins.sql): District Admins and
-- RSAMDIO still earn topic_participation/points_ledger rows like anyone
-- else, they just don't appear in the ranked output. No prior test file
-- covered get_leaderboard() at all, so this also covers the ordinary
-- ranked case as a baseline.
-- Run with: supabase db reset && supabase test db

begin;
select plan(8);

insert into auth.users (id, email) values
  ('c0000000-0000-0000-0000-000000000001', 'lb-rsamdio@test.local'),
  ('c0000000-0000-0000-0000-000000000002', 'lb-admin@test.local'),
  ('c0000000-0000-0000-0000-000000000003', 'lb-member@test.local');

insert into public.districts (id, name) values
  ('f0000000-0000-0000-0000-00000000000a', 'Leaderboard Test District');

insert into public.profiles (id, role, status, district_id, display_name, email) values
  ('c0000000-0000-0000-0000-000000000001', 'rsamdio', 'active', null, 'LB Rsamdio', 'lb-rsamdio@test.local'),
  ('c0000000-0000-0000-0000-000000000002', 'district_admin', 'active', 'f0000000-0000-0000-0000-00000000000a', 'LB Admin', 'lb-admin@test.local'),
  ('c0000000-0000-0000-0000-000000000003', 'user', 'active', 'f0000000-0000-0000-0000-00000000000a', 'LB Member', 'lb-member@test.local');

-- A live topic all three can post in.
insert into public.topics (id, title, description, requested_by, status, approved_by, approved_at, expires_at)
values ('f1000000-0000-0000-0000-000000000001', 'Leaderboard Test Topic', 'desc',
        'c0000000-0000-0000-0000-000000000003', 'live', 'c0000000-0000-0000-0000-000000000001',
        now(), now() + interval '48 hours');

-- Each of the three posts one message in the live topic, firing
-- app_private.record_topic_participation() (topic_participation row +
-- award_points('topic_participation', +10)) regardless of role — that
-- part of the pipeline is deliberately untouched by 00000000000025.
set local role authenticated;
set local request.jwt.claims = '{"sub":"c0000000-0000-0000-0000-000000000001","role":"authenticated"}';
insert into public.messages (topic_id, sender_id, body) values ('f1000000-0000-0000-0000-000000000001', 'c0000000-0000-0000-0000-000000000001', 'hello from rsamdio');
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"c0000000-0000-0000-0000-000000000002","role":"authenticated"}';
insert into public.messages (topic_id, sender_id, body) values ('f1000000-0000-0000-0000-000000000001', 'c0000000-0000-0000-0000-000000000002', 'hello from the district admin');
reset role;

set local role authenticated;
set local request.jwt.claims = '{"sub":"c0000000-0000-0000-0000-000000000003","role":"authenticated"}';
insert into public.messages (topic_id, sender_id, body) values ('f1000000-0000-0000-0000-000000000001', 'c0000000-0000-0000-0000-000000000003', 'hello from the member');
reset role;

-- =========================================================================
-- 1) All three still earn topic_participation and points_ledger rows —
-- admins are excluded from RANKING, not from EARNING.
-- =========================================================================
select is(
  (select count(*)::int from public.topic_participation where profile_id = 'c0000000-0000-0000-0000-000000000002' and topic_id = 'f1000000-0000-0000-0000-000000000001'),
  1,
  'District Admin still gets a topic_participation row for participating'
);
select is(
  (select count(*)::int from public.topic_participation where profile_id = 'c0000000-0000-0000-0000-000000000001' and topic_id = 'f1000000-0000-0000-0000-000000000001'),
  1,
  'RSAMDIO still gets a topic_participation row for participating'
);
select is(
  (select points from public.points_ledger where profile_id = 'c0000000-0000-0000-0000-000000000002' and reason_code = 'topic_participation' and reference = 'f1000000-0000-0000-0000-000000000001'),
  10,
  'District Admin still earns the +10 topic_participation points_ledger row'
);
select is(
  (select points from public.points_ledger where profile_id = 'c0000000-0000-0000-0000-000000000001' and reason_code = 'topic_participation' and reference = 'f1000000-0000-0000-0000-000000000001'),
  10,
  'RSAMDIO still earns the +10 topic_participation points_ledger row'
);

-- =========================================================================
-- 2) get_leaderboard() (global, all-time) ranks the plain member but
-- excludes both admin accounts from the output entirely.
-- =========================================================================
set local role authenticated;
set local request.jwt.claims = '{"sub":"c0000000-0000-0000-0000-000000000003","role":"authenticated"}';

create temporary table t_board as
  select * from public.get_leaderboard(null, 'alltime', null);

select is(
  (select count(*)::int from t_board where profile_id = 'c0000000-0000-0000-0000-000000000003'),
  1,
  'The plain member appears in get_leaderboard() output'
);
select is(
  (select count(*)::int from t_board where profile_id = 'c0000000-0000-0000-0000-000000000002'),
  0,
  'The District Admin does NOT appear in get_leaderboard() output despite participating'
);
select is(
  (select count(*)::int from t_board where profile_id = 'c0000000-0000-0000-0000-000000000001'),
  0,
  'RSAMDIO does NOT appear in get_leaderboard() output despite participating'
);
select is(
  (select count(*)::int from t_board),
  1,
  'get_leaderboard() returns exactly one row: the only ranking-eligible participant'
);
drop table t_board;
reset role;

select * from finish();
rollback;
