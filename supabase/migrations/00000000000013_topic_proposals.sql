-- Topic proposals + voting (SPEC.md PHASE 2: TOPIC PROPOSALS AND VOTING).
-- This pass builds the proposal/vote tables, RLS, the pending-proposal
-- spam cap, and vote-awards-points wiring — the full review/publish
-- workflow (RSAMDIO editing/publishing/rejecting, voting-window close,
-- nomination into a live topic) is Phase 2 build-out, not this pass.

create table public.topic_proposals (
  id                  uuid primary key default gen_random_uuid(),
  title               text not null check (char_length(btrim(title)) > 0),
  description         text,
  submitted_by        uuid not null references public.profiles (id),
  status              text not null default 'draft'
                        check (status in ('draft', 'under_review', 'voting', 'nominated', 'rejected')),
  -- District admin endorsement: optional, advisory, never gates
  -- publication (RSAMDIO is the sole required approver). Nullable by
  -- design and treated as REMOVABLE per SPEC.md TOPIC APPROVAL (revised)
  -- — do not add a NOT NULL or a check requiring it later without
  -- re-reading that section.
  endorsed_by         uuid references public.profiles (id),
  endorsed_at         timestamptz,
  reviewed_by         uuid references public.profiles (id),
  reviewed_at         timestamptz,
  voting_opens_at     timestamptz,
  voting_closes_at    timestamptz,
  nominated_topic_id  uuid references public.topics (id),
  created_at          timestamptz not null default now()
);

create index topic_proposals_submitted_by_idx on public.topic_proposals (submitted_by);
create index topic_proposals_status_idx on public.topic_proposals (status);

alter table public.topic_proposals enable row level security;

create policy topic_proposals_select on public.topic_proposals
  for select to authenticated
  using (
    app_private.is_rsamdio()
    or submitted_by = auth.uid()
    or (status in ('voting', 'nominated') and app_private.is_active())
  );

create policy topic_proposals_insert on public.topic_proposals
  for insert to authenticated
  with check (
    app_private.is_active_district_admin()
    and submitted_by = auth.uid()
    and status in ('draft', 'under_review')
  );

-- Row-level boundary only (RSAMDIO or the submitter); the full state
-- machine (who may transition which status to what) is Phase 2
-- build-out and deliberately not enforced by a guard trigger yet.
create policy topic_proposals_update on public.topic_proposals
  for update to authenticated
  using (app_private.is_rsamdio() or submitted_by = auth.uid())
  with check (app_private.is_rsamdio() or submitted_by = auth.uid());

grant select, insert, update on public.topic_proposals to authenticated;

-- ---------------------------------------------------------------------
-- Proposal spam guard: cap concurrent non-terminal proposals per
-- submitter (config-driven, default 3). SPEC.md PROPOSAL SPAM GUARD.
-- ---------------------------------------------------------------------
create or replace function app_private.enforce_proposal_cap()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_cap int;
  v_pending_count int;
begin
  select coalesce((value->>'value')::int, 3) into v_cap
  from public.config where key = 'max_pending_proposals_per_user';
  v_cap := coalesce(v_cap, 3);

  select count(*) into v_pending_count
  from public.topic_proposals
  where submitted_by = NEW.submitted_by
    and status not in ('nominated', 'rejected');

  if v_pending_count >= v_cap then
    raise exception 'You already have % pending proposals (max %)', v_pending_count, v_cap;
  end if;

  return NEW;
end;
$func$;

create trigger topic_proposals_cap_guard
  before insert on public.topic_proposals
  for each row execute function app_private.enforce_proposal_cap();

insert into public.config (key, value) values
  ('max_pending_proposals_per_user', '{"value": 3}'::jsonb)
on conflict (key) do nothing;

-- ---------------------------------------------------------------------
-- Votes: one per user per proposal (the primary key is the immutability
-- guarantee — no update/delete policy exists, so a cast vote cannot be
-- changed), only while the proposal is in its voting window, only by
-- active users.
-- ---------------------------------------------------------------------
create table public.topic_proposal_votes (
  proposal_id  uuid not null references public.topic_proposals (id),
  voter_id     uuid not null references public.profiles (id),
  created_at   timestamptz not null default now(),
  primary key (proposal_id, voter_id)
);

alter table public.topic_proposal_votes enable row level security;

create policy topic_proposal_votes_select on public.topic_proposal_votes
  for select to authenticated
  using (app_private.is_rsamdio() or voter_id = auth.uid());

create policy topic_proposal_votes_insert on public.topic_proposal_votes
  for insert to authenticated
  with check (
    app_private.is_active()
    and voter_id = auth.uid()
    and exists (
      select 1 from public.topic_proposals p
      where p.id = proposal_id and p.status = 'voting'
    )
  );

grant select, insert on public.topic_proposal_votes to authenticated;

create or replace function app_private.award_vote_points()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
begin
  perform app_private.award_points(NEW.voter_id, 'proposal_vote', 2, NEW.proposal_id);
  return NEW;
end;
$func$;

create trigger topic_proposal_votes_award
  after insert on public.topic_proposal_votes
  for each row execute function app_private.award_vote_points();
