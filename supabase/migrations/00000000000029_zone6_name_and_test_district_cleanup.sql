-- Two unrelated data-cleanup items, both pure data (no RLS/schema/logic
-- changes), bundled into one migration per the request that introduced them:
--
-- 1. Zone 6's name is currently the literal string 'Name pending' — a
--    placeholder set intentionally in migration 27 while its real MDIO
--    name was unknown. That placeholder is now unwanted: the console
--    should render it exactly like the other nameless zones (bare
--    "Zone 6"), so null it out the same way migration 28 did for zones
--    whose name was redundant with their own number.
--
-- 2. Districts left over from early manual testing (name contains "test",
--    case-insensitive) are deleted. Any profile still pointing at one is
--    meant to be moved to Unassigned (district_id = null) rather than
--    deleted — a leftover test district is noise, a member's account is
--    not. In practice "Unassigned" is not a legal state for a member: the
--    profiles_district_by_role check constraint requires every
--    'user'/'district_admin' row to carry a non-null district_id (only
--    'rsamdio' may be null), and relaxing that is a schema change this
--    migration is explicitly not meant to make. So: a test district with
--    zero referencing profiles (true for every one found in production at
--    the time of writing) is deleted outright; if one is ever found WITH
--    members attached, it is left in place with a NOTICE instead of
--    either violating that constraint or silently deleting real accounts.

update public.zones
set name = null
where number = 6
  and name = 'Name pending';

do $$
declare
  r record;
  member_count int;
begin
  for r in select id, name from public.districts where name ilike '%test%' loop
    select count(*) into member_count from public.profiles where district_id = r.id;

    if member_count = 0 then
      raise notice 'Deleting test district: % (%)', r.name, r.id;
      delete from public.districts where id = r.id;
    else
      raise notice 'Skipping test district % (%) — % member(s) still reference it and cannot be reassigned to Unassigned (profiles require a district). Reassign them to a real district manually, then re-run this cleanup.', r.name, r.id, member_count;
    end if;
  end loop;
end $$;
