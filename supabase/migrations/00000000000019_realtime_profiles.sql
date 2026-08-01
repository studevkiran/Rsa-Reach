-- pending-review.html watches the caller's own profile row live (so a
-- District Admin's approval moves them straight into the app with no
-- manual refresh) — needs profiles in the Realtime publication alongside
-- messages/topics (00000000000015_realtime.sql). RLS (id = auth.uid())
-- already limits what a subscriber receives to their own row.
alter publication supabase_realtime add table public.profiles;
