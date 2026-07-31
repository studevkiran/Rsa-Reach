-- Postgres denies at the grant level before RLS ever runs. Supabase's
-- default ACLs only give `authenticated`/`anon` DELETE+TRIGGER+REFERENCES+
-- MAINTAIN on tables created by the migration role, not SELECT/INSERT/
-- UPDATE — those need explicit grants here. RLS policies above are what
-- actually narrow these down per row; nothing is granted to `anon` since
-- every flow in this app requires a signed-in auth session first.
grant select, insert, update on public.districts     to authenticated;
grant select, insert, update on public.profiles       to authenticated;
grant select, insert, update on public.topics         to authenticated;
grant select, insert         on public.messages       to authenticated;
grant select, insert, update, delete on public.denylist to authenticated;
grant select, insert, update, delete on public.config   to authenticated;
grant select, update         on public.notifications  to authenticated;
