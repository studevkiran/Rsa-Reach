-- Moderation: normalization, denylist enforcement, rate limiting.
-- Lives entirely in the database (BEFORE INSERT trigger on messages) because
-- clients call PostgREST directly — there is no server-side layer to trust.

-- ---------------------------------------------------------------------
-- Normalize: lowercase, strip accents/unicode lookalikes, map leetspeak,
-- strip punctuation to whitespace (preserves word boundaries), collapse
-- 3+ repeated characters down to 1 ("fuuuuck" -> "fuck"), collapse
-- whitespace. Two-character doubles like "class"/"assessment" are left
-- alone, which is what keeps the later word-boundary match from tripping
-- on them.
-- ---------------------------------------------------------------------
create or replace function app_private.normalize_moderation_text(p_text text)
returns text
language sql
immutable
set search_path = pg_catalog, public, extensions
as $$
  select trim(
    regexp_replace(
      regexp_replace(
        regexp_replace(
          translate(lower(unaccent(coalesce(p_text, ''))), '01@$3', 'oiase'),
          '[^a-z0-9]+', ' ', 'g'
        ),
        '(.)\1{2,}', '\1', 'g'
      ),
      '\s+', ' ', 'g'
    )
  );
$$;

revoke all on function app_private.normalize_moderation_text(text) from public, anon;
grant execute on function app_private.normalize_moderation_text(text) to authenticated;

-- Keep stored denylist terms normalized the same way, so matching is a
-- straightforward comparison against already-normalized text.
create or replace function app_private.normalize_denylist_term()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
begin
  NEW.term := app_private.normalize_moderation_text(NEW.term);
  if NEW.term = '' then
    raise exception 'Denylist term cannot be empty after normalization';
  end if;
  return NEW;
end;
$func$;

create trigger denylist_normalize
  before insert or update on public.denylist
  for each row execute function app_private.normalize_denylist_term();

-- ---------------------------------------------------------------------
-- BEFORE INSERT trigger: rate limit, then denylist check.
--
-- A blocked row is skipped via RETURN NULL rather than RAISE EXCEPTION.
-- That keeps the transaction alive, so the violation counter update
-- below is a plain UPDATE in the *same* transaction as the (skipped)
-- INSERT — no autonomous/cross-connection trick needed, and the whole
-- thing works identically on a hosted Supabase project. The tradeoff:
-- a bare `insert into messages ...` now succeeds with zero rows instead
-- of erroring, which is opaque to a client that doesn't check the row
-- count. public.post_message() below exists specifically to give
-- PostgREST callers an unambiguous blocked/ok response.
--
-- The reason for a block is handed back via a transaction-local GUC
-- (`app.moderation_block_reason`) rather than an OUT parameter, since a
-- skipped BEFORE INSERT row has no other channel back to the caller.
-- ---------------------------------------------------------------------
create or replace function app_private.moderate_message()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, extensions
as $func$
declare
  v_rate_limit int;
  v_recent_count int;
  v_hit text;
  v_normalized text;
  v_threshold int;
begin
  perform set_config('app.moderation_block_reason', '', true);

  if not app_private.is_active() then
    raise exception 'Only active users may post messages';
  end if;

  if NEW.sender_id is distinct from auth.uid() then
    raise exception 'Cannot post messages on behalf of another user';
  end if;

  select coalesce((value->>'value')::int, 10) into v_rate_limit
  from public.config where key = 'message_rate_limit_per_minute';
  v_rate_limit := coalesce(v_rate_limit, 10);

  select count(*) into v_recent_count
  from public.messages
  where sender_id = NEW.sender_id
    and created_at > now() - interval '60 seconds';

  if v_recent_count >= v_rate_limit then
    perform set_config('app.moderation_block_reason', 'rate_limited', true);
    return null;
  end if;

  v_normalized := app_private.normalize_moderation_text(NEW.body);

  select term into v_hit
  from public.denylist
  where v_normalized ~ ('\y' || regexp_replace(term, '\s+', '\\s+', 'g') || '\y')
  limit 1;

  if v_hit is null then
    return NEW;
  end if;

  select coalesce((value->>'value')::int, 3) into v_threshold
  from public.config where key = 'violation_suspend_threshold';
  v_threshold := coalesce(v_threshold, 3);

  -- This function is SECURITY DEFINER (owned by postgres), so the UPDATE
  -- below runs with current_user = 'postgres' regardless of who called
  -- this trigger — which is exactly the (unforgeable) signal
  -- app_private.enforce_profile_changes checks to let a sender's own
  -- violation_count/status through their own update guard. No session GUC
  -- involved: an ordinary `authenticated` client can freely call
  -- set_config() on any custom GUC, so a GUC would not have been a real
  -- boundary here.
  with updated as (
    update public.profiles
    set violation_count = violation_count + 1,
        status = case
          when violation_count + 1 >= v_threshold and status = 'active' then 'suspended'
          else status
        end,
        updated_at = now()
    where id = NEW.sender_id
    returning id, district_id, status
  )
  insert into public.notifications (district_id, title, body)
  select district_id, 'User auto-suspended',
    'Profile ' || id || ' was auto-suspended after repeated moderation violations.'
  from updated where status = 'suspended';

  perform set_config('app.moderation_block_reason', 'blocked_content', true);
  return null;
end;
$func$;

create trigger messages_moderate
  before insert on public.messages
  for each row execute function app_private.moderate_message();

-- ---------------------------------------------------------------------
-- Client-facing RPC wrapper. A bare `insert into messages` still goes
-- through the exact same trigger and is just as unbypassable — this only
-- exists to turn "0 rows, no error" into a response a UI can act on.
-- SECURITY INVOKER (the default): it performs the insert as the calling
-- user, so RLS and the trigger apply exactly as they would to a direct
-- PostgREST insert.
-- ---------------------------------------------------------------------
create or replace function public.post_message(p_topic_id uuid, p_body text)
returns table (ok boolean, message_id uuid, reason text)
language plpgsql
security invoker
set search_path = pg_catalog, public
as $func$
declare
  v_id uuid;
begin
  insert into public.messages (topic_id, sender_id, body)
  values (p_topic_id, auth.uid(), p_body)
  returning id into v_id;

  if v_id is not null then
    return query select true, v_id, null::text;
    return;
  end if;

  return query select
    false,
    null::uuid,
    coalesce(nullif(current_setting('app.moderation_block_reason', true), ''), 'rejected');
end;
$func$;

revoke all on function public.post_message(uuid, text) from public, anon;
grant execute on function public.post_message(uuid, text) to authenticated;
