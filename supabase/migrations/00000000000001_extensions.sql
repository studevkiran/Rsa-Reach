-- Extensions required by the schema, RLS helpers, moderation trigger, and pgTAP tests.
create extension if not exists pgcrypto with schema extensions;
create extension if not exists unaccent with schema extensions;
create extension if not exists pgtap with schema extensions;
