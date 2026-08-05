-- Fixes zones whose name is redundant with their own number ("Zone 4" as
-- the name of zone number 4 renders as "Zone 4 — Zone 4" in the console,
-- which always shows "Zone {number} — {name}"). The MDIO source simply
-- doesn't give these zones a distinct proper name — it's a numbered zone
-- with a description, nothing else — so the honest representation is
-- name = NULL, not a self-referential string. The console's zoneHeading()
-- helper already renders "Zone {number}" alone when name is null/empty;
-- this migration makes the stored data match that, instead of relying on
-- the render-layer workaround alone.
--
-- Zone 6's 'Name pending' is a real (if provisional) distinct name, not
-- redundant with its number, and is deliberately left untouched.

alter table public.zones alter column name drop not null;

update public.zones
set name = null
where name is not null
  and (
    regexp_replace(trim(name), '\s+', ' ', 'g') = 'Zone ' || number
    or regexp_replace(trim(name), '\s+', ' ', 'g') = 'Zone ' || number || ' —'
    or trim(name) = number::text
  );
