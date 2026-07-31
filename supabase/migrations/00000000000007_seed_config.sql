-- Default config values and starter denylist. Real profanity lists are an
-- RSAMDIO admin responsibility managed through the denylist table at
-- runtime; the terms seeded here are deliberately test-safe placeholders
-- so pgTAP has a known, non-offensive term to exercise the trigger with.
insert into public.config (key, value) values
  ('violation_suspend_threshold', '{"value": 3}'::jsonb),
  ('message_rate_limit_per_minute', '{"value": 10}'::jsonb),
  ('content_retention_days', '{"value": 90}'::jsonb)
on conflict (key) do nothing;

insert into public.denylist (term, language) values
  ('testbadword', 'en'),
  ('kntestbadword', 'kn'),
  ('hitestbadword', 'hi')
on conflict (term) do nothing;
