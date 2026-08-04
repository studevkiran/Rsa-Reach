PROJECT: RSA REACH — new build from scratch

Fresh project, empty folder. Nothing carries over except two UI pieces I'm
providing separately: the landing page design and the profile card. Reuse
their HTML/CSS as the visual starting point; rebuild everything else.

=== PRODUCT FRAMING (READ THIS FIRST) ===
RSA Reach is a shared discussion platform for ALL Rotaractors across every
district — closer in spirit to Discord/Reddit/Quora than to a
district-siloed internal tool. Topics and chat are platform-wide: any
active user, regardless of district, sees and participates in the same
live topic and the same message stream.

Districts exist for exactly two purposes:
  1. Gatekeeping — who is allowed in. Access requests are approved by a
     District Admin.
  2. Accountability — who vouches for a user and is responsible for
     moderating/approving their district's members.
Districts do NOT partition content, topics, chat, or the leaderboard's
global view. This is already reflected in the database layer (see RLS
REQUIREMENTS below): topics/messages RLS has no district_id check at
all, and get_leaderboard()'s district filter is an optional *view* over
the same platform-wide data, not a content boundary. When building
screens, never gate topic/chat visibility on the viewer's district.

=== STACK ===
- Supabase: Postgres, Auth (Google OAuth + email), RLS, Realtime
- Frontend: static HTML/CSS/JS (no framework unless you justify it)
- Hosting: Netlify
- Scheduling: pg_cron for expiry + GitHub Actions cron every 2 days
  hitting the Supabase REST API to prevent free-tier project pausing
- Migrations versioned in supabase/migrations/

=== HIERARCHY (3 tiers) ===
- RSAMDIO (super admin): creates districts, assigns/removes district
  admins, manages denylist and config. Full cross-district visibility.
- District Admin: approves/rejects user access requests for their own
  district. Approves topic requests.
- User: belongs to exactly one district.
Each tier is managed by the tier above it. (District scoping here is
about who manages/vouches for whom — see PRODUCT FRAMING above; it does
not extend to content visibility.)

=== ACCESS FLOW (no open signup) ===
- Visitor requests access and selects a district from a dropdown.
- Profile created with status = 'pending'. No app access.
- District Admin approves → 'active', rejects → 'rejected'.
- Statuses: pending | active | rejected | suspended.
- CRITICAL: Google login creates an auth user instantly. An auth session
  must NEVER imply access. Every RLS policy checks the profile row's
  status = 'active', not just auth.uid() IS NOT NULL.

=== POST-LOGIN LANDING SCREEN ===
An active user does not land on a dashboard after login. They land
directly on the current live topic's chat:
  - Topic heading (title) at the top.
  - Live chat feed below it (Supabase Realtime).
  - Countdown to expires_at visible near the heading.
If there is no live topic at the moment, this screen shows an empty
state (not an error) — see SCREENS below for the loading/empty/error
state requirement.
Non-active users (pending/rejected/suspended) never reach this screen;
they land on pending-review or an equivalent status screen instead.

=== TOPICS + CHAT ===
- Users request topics (title + description) → status 'pending'.
- Approved by the requester's own District Admin or by RSAMDIO →
  status 'live', expires_at = now() + interval '48 hours'.
- Expiry is FIXED from approval, not extended by activity.
- Topics are PLATFORM-WIDE — visible to all active users, not
  district-scoped.
- Messages belong to a topic. Supabase Realtime for live updates.
- After expiry, topic and messages are invisible to everyone EXCEPT
  RSAMDIO. Enforce in the RLS policy, not by moving or deleting rows:
    readable IF (expires_at > now()) OR (caller role = 'rsamdio')
  pg_cron only flips a housekeeping status flag; it must not control
  visibility.
- Log every RSAMDIO read of expired content to the audit table.
- Hard-purge expired content after a retention window (default 90 days),
  stored in a config table, not hardcoded.
- Show a live countdown on each topic.

=== MODERATION (must be unbypassable) ===
- Denylist in a table, editable by RSAMDIO only.
- Enforce with a BEFORE INSERT trigger on messages — NOT in client code,
  NOT only in an Edge Function. Clients call PostgREST directly, so the
  check must live in the database.
- Trigger logic: normalize (lowercase, strip punctuation and repeated
  chars, map leetspeak 0→o 1→i @→a $→s 3→e, handle unicode lookalikes),
  then word-boundary regex match — not substring (avoid false positives
  like "class", "assessment").
- On match: the insert is rejected and the profile's violation counter is
  incremented in the same transaction. Auto-suspend after N violations
  (configurable). Notify their admin.
- English + Kannada + Hindi transliterated entries.
- Rate-limit message inserts.

=== LEADERBOARD (PHASE 1) ===
- Metric: distinct topics participated in — monthly and all-time.
- IMPORTANT: this counts participation in EXPIRED topics, which RLS hides
  from normal users. A plain COUNT(DISTINCT topic_id) will return zero for
  everyone. Use a SECURITY DEFINER function that returns counts without
  exposing content, or a trigger-maintained aggregate table.
- District and global views. Show the caller's own rank. Handle ties and
  empty states.
- This metric is superseded by the Phase 2 points system below — build
  and ship this simpler version first (the database layer for it already
  exists), then replace it when Phase 2's build order comes up.

=== RLS REQUIREMENTS (the security boundary) ===
- RLS enabled on EVERY table. None left open.
- A District Admin must not read or modify rows outside their district by
  changing an ID in the request (IDOR — OWASP API1/API3).
- Users cannot update their own role, status, or district.
- Only RSAMDIO writes to denylist and config tables.
- AVOID INFINITE RECURSION: a policy on `profiles` that queries `profiles`
  will recurse. Use a SECURITY DEFINER helper or a JWT custom claim to
  resolve the caller's role and district.
- Audit table is append-only: insert allowed, update/delete denied to
  everyone including RSAMDIO.
- Phase 2 adds proposals/votes/upvotes/highlights tables. When those are
  built, they get the same unbypassable-RLS + SECURITY DEFINER-helper
  treatment as everything above — no code yet; recorded here so Phase 2
  doesn't quietly relax the bar.

=== PHASE 2: TOPIC PROPOSALS AND VOTING ===
Additive to the existing topic lifecycle — the Phase 1 flow (user
requests a topic, a District Admin or RSAMDIO approves it directly) keeps
working unchanged. This is a new, parallel flow:
  1. A District Admin submits a topic proposal.
  2. The proposal is visible ONLY to RSAMDIO at first — not to users, not
     to other District Admins.
  3. RSAMDIO reviews it, may EDIT the title/description, then either
     publishes it for voting or rejects it.
  4. A published proposal enters a voting window; all active users
     (platform-wide, not district-scoped) may vote.
  5. When the window closes, the highest-voted proposal is nominated and
     becomes the next 48-hour session topic, going live the same way a
     Phase-1-approved topic does.
Proposal states: draft | under_review | voting | nominated | rejected
Rules:
  - One vote per user per proposal.
  - Votes are immutable once cast — no changing your vote.
  - Ties are broken manually by RSAMDIO; no automatic tiebreak.

TOPIC APPROVAL (revised): Publication requires RSAMDIO, full stop. A
District Admin's endorsement is OPTIONAL and purely advisory — it does
not gate publication in any way; RSAMDIO retains final authority in all
cases, with or without an endorsement present. Modeled as two nullable
fields on the proposal (endorsed_by, endorsed_at) rather than a required
join/step, specifically so the endorsement requirement can be dropped
entirely later without a schema migration. Treat this field pair as
REMOVABLE — it is not a durable commitment to keep endorsement in the
product.

PROPOSAL SPAM GUARD (minimal, now): concurrent pending proposals (status
not in nominated/rejected) are capped per submitting user, config-driven,
default 3, enforced in the database (an insert past the cap is
rejected). This is a floor, not the full picture — proposal
triage/sorting for RSAMDIO's review queue is explicitly deferred; see
OPEN QUESTIONS.

=== PHASE 2: REACTIONS ===
Lightweight, purely expressive reactions on messages — distinct from
upvotes above. Reactions award ZERO points; they exist for tone/vibe, not
scoring.
- Asset: a self-hosted SVG at public/assets/reaction-spark.svg (a pink
  four-point spark, supplied by the project owner), referenced by
  relative path only. No third-party CDN URLs. Do NOT use the Rotary or
  Rotaract wheel mark for this or any other UI element — it is a Rotary
  International trademark, and vectorizing/redrawing it does not change
  that.
- Reaction type is a strict enum (FK to an allowed-values table), never
  free text, never a URL, never client-supplied renderable content. The
  frontend renders from a local asset map keyed by that enum only.
- Delivery: reactions are rows in an RLS-governed table, distributed to
  clients via Postgres changes (or Realtime Authorization with RLS on
  realtime.messages) — never sent as free-form Realtime broadcast
  payloads. An unsecured broadcast channel lets any client publish
  arbitrary payloads to it: reaction spoofing, screen flooding, and
  payload injection are all trivial against that pattern, which is why
  it's excluded outright.
- Only active users may react, and only on a message in a currently-live
  (non-expired) topic. Suspended users are blocked.
- Server-side rate limit, config-driven, default 10 per user per minute.

=== PHASE 2: POINTS AND LEADERBOARD SCORING ===
Replaces the Phase 1 "distinct topics participated in" metric with a
points system.

| Action                                      | Points                            |
|----------------------------------------------|------------------------------------|
| Participate in a topic (>=1 clean message)    | +10, once per topic               |
| Vote on a topic proposal                      | +2                                 |
| Your proposed topic wins the vote             | +25                                |
| Receive a qualifying upvote                   | +2 each, capped at +20 per topic  |
| Admin highlight on your message               | +15                                |
| Message blocked by moderation                 | -5                                 |

CRITICAL — points must not reward volume. Participation points are
awarded ONCE per topic regardless of message count. Never award points
per message. (The existing topic_participation table already enforces
"once per topic" for the Phase 1 metric — the same one-row-per-(profile,
topic) shape is the right foundation for the +10 participation point.)

Points ledger architecture (settled, not open):
- points_ledger is APPEND-ONLY. No UPDATE or DELETE for any role,
  including RSAMDIO. A mistaken award is corrected with a compensating
  negative row, never by editing or removing the original.
- No client role may INSERT into points_ledger directly — not even
  RSAMDIO through a raw table insert. Every award flows through a
  SECURITY DEFINER function that verifies eligibility server-side
  (active status, action legitimacy) before writing.
- A UNIQUE constraint on (user, reason_code, reference) is the anti-replay
  guarantee: the same action can never be awarded twice, full stop — no
  double-submit, no replay, regardless of how many times the triggering
  event fires.
- A cached total (profiles.points_total) exists for fast reads, but it
  must always be rebuildable from the ledger — it is a derived cache, not
  a second source of truth. A reconciliation function recomputes the true
  total from the ledger and reports any drift from the cached value.
- Suspended users: points are frozen (no further accrual while
  suspended) and they are excluded from the leaderboard entirely.
- District Admins and RSAMDIO are excluded from get_leaderboard()'s
  ranked output, full stop — a product decision, not a bug. They
  moderate the sessions, approve the topics, and can award an admin
  highlight for +15; they should not also compete in a ranking those
  powers influence. (clear_violation() is RSAMDIO-only, not a District
  Admin power — corrected here after the original wording claimed
  otherwise.) They still EARN normally
  — topic_participation rows and points_ledger entries are recorded for
  them exactly like anyone else — they are just filtered out of the
  ranked result set itself. If a District Admin or RSAMDIO is later
  demoted back to a plain user, their accumulated history is already
  intact and they resume appearing in rankings with no backfill needed.
- Every points-awarding RPC is rate-limited server-side, same pattern as
  message/reaction rate limiting.

=== PHASE 2: UPVOTES ===
Any active user can upvote any message. Rules:
- An upvote from a user in the SAME DISTRICT as the message author is
  recorded but awards ZERO points. Only cross-district upvotes score.
  This is deliberate: it stops friend groups inflating each other.
- Max 5 upvotes given per user per topic.
- No self-upvotes.
- No upvoting a message in an expired topic.
- Suspended users cannot upvote and their existing upvotes stop counting.
- Upvote records must be content-free and must NOT have a foreign key to
  messages or topics, so the 90-day retention purge never erases earned
  points. Follow the same pattern as the existing topic_participation
  table.

=== PHASE 2: ADMIN HIGHLIGHT ===
A District Admin or RSAMDIO can mark a message as highlighted, awarding
the author +15. One highlight per message. Logged to the audit table.

=== PHASE 3: FUTURE SCOPE (record only, do not design) ===
Quizzes and engagement games that award points into the same leaderboard.

=== BUILD ORDER — do not change ===
Phase 1 (now): the screens for the existing chat system.
Phase 2 (after Phase 1 works end-to-end): proposals, voting, points, upvotes.
Phase 3: games and quizzes.

=== SCREENS ===
Landing (public, use my design), request-access, pending-review,
live-chat (post-login landing — see POST-LOGIN LANDING SCREEN above),
topics (browse/history and request a new topic), leaderboard, profile
(use my card design), district-admin, rsamdio-console, 404.
The original "dashboard" and standalone "chat" screens are superseded by
live-chat: it IS the post-login landing, not a secondary screen reached
from a dashboard.
Mobile-first. Every screen needs loading, empty, and error states.

=== DELIVERABLES (Phase 1 scope) ===
1. SQL migrations: schema, indexes, RLS policies, triggers, pg_cron jobs
2. Idempotent seed script for the first RSAMDIO account (service-role key)
3. pgTAP tests covering: cross-district admin approval attempt, self role
   escalation, non-admin denylist write, expired-topic read as normal user
   vs RSAMDIO, blocked-term insert, unapproved user attempting any action
4. All screens with the Supabase data layer wired up
5. netlify.toml with redirects and security headers
6. GitHub Actions keep-alive workflow
7. .env.example. Never commit real keys. The service_role key must NEVER
   reach the browser — anon key only on the client.
Phase 2/3 deliverables will be specified when their build order comes up.

=== SETUP NOTES ===
- Google OAuth needs the redirect URL registered in BOTH the Google Cloud
  console and Supabase Auth settings, including the Netlify production URL
  and localhost for development. Flag this in the README.

=== OPEN QUESTIONS ===
- Can more than one topic be 'live' at the same time? The current DB
  schema/RLS does not enforce single-live-topic exclusivity, but the new
  post-login landing screen assumes one "current topic." Needs a decision
  before that screen is built: either enforce exclusivity (DB constraint)
  or design the landing screen to pick/display one deterministically
  among several.
- Phase 2 voting window: how long does voting stay open before the
  window closes and a winner is nominated?
- Phase 2: what happens to a proposal that loses its voting window —
  discarded permanently, or eligible for resubmission in a later window?
- Phase 2: can RSAMDIO submit a proposal directly, or must every
  proposal originate from a District Admin?
- Phase 2: can an admin highlight be removed/reversed, and if so does
  that revoke the +15? (If yes, it's a compensating -15 ledger row per
  the append-only rule above, not an edit/delete — but whether reversal
  is offered in the product at all is still undecided.)
- Phase 2: RSAMDIO's proposal review queue currently has no triage or
  sorting beyond the raw pending-proposal cap (default 3 concurrent per
  submitter) — full triage/sorting is explicitly deferred to a later
  iteration.
- Google OAuth production credentials and the Netlify production domain:
  who registers/owns these?
- Moderation is currently binary (block outright) with no "flag for
  review" severity tier — a denylist entry can't be marked as merely
  suspicious rather than an automatic block. blocked_attempts (added
  when porting the admin screens) gives admins visibility into what's
  being blocked, but a manual-review queue for borderline content is
  explicitly deferred to Phase 3, not designed here.

Build the database layer first (schema → RLS → triggers → tests) and show
me passing tests before writing any frontend.
