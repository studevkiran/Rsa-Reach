-- Seeds the four MDIO-directory zones (4, 5, 6, 7) and their district
-- assignments, from data/zones-seed.md as captured 2026-08-05.
--
-- Source-data notes:
-- - Zone 4's stated district count (11) doesn't match what's actually
--   listed (12); Zone 5 states 12, lists 11; Zone 6 states 8, lists 7;
--   Zone 7's stated and listed counts agree (10). Seeded exactly what's
--   listed in every case, 40 districts total — no stated count is
--   stored anywhere; the console always computes a zone's district
--   count live from the actual rows.
-- - Zone 6 has no name or description in the source. Seeded with
--   name = 'Name pending' (the console renders zone headings as
--   "Zone {number} — {name}", so this reads as "Zone 6 — Name pending"
--   rather than duplicating "Zone 6") and a description flagging it as
--   incomplete, so it's obviously visible in the zones list until
--   RSAMDIO fills it in via the zone edit modal.
-- - Two districts already existed in production before this migration
--   (RI DISTRICT 3131, RI District 3181 — inconsistent casing, and a
--   different name format from this seed data's "District 3181"), each
--   with one profile already pointing at it. Matched below by the
--   district NUMBER extracted from the existing name (not string
--   equality), specifically so that casing/format drift like this can't
--   produce an accidental duplicate row; updated in place (same id, so
--   the existing profiles' district_id FK is completely untouched) and
--   renamed to the normalized 'RI District {number}' format used for
--   every other row.
-- - Club counts in the source are approximate ("80+ Clubs"); only the
--   numeric part is stored.
-- - zone_id is what actually organizes the console (grouping,
--   subtotals). drr_name/club_count/country are display-only for the
--   zone and district profile views and stay nullable by design — DRR
--   turnover every Rotary year means blanking a stale name should never
--   require a migration.

insert into public.zones (number, name, description, countries, data_updated_at) values
  (4, 'Zone 4', 'Coordinating youth leadership and community development across Northern India, Western India, and Mumbai.', array['India'], now()),
  (5, 'Zone 5', 'Empowering communities through ecological preservation, literacy programs, and vocational training across South India, Sri Lanka, and the Maldives.', array['India', 'Sri Lanka', 'Maldives'], now()),
  (6, 'Name pending', 'Name and description not yet available from the MDIO directory — update from the zone edit modal.', array['India', 'Nepal'], now()),
  (7, 'Zone 7', 'Leading community service, professional development, and fellowship programs across Southern peninsular India and Western Maharashtra.', array['India'], now());

-- Update existing districts (matched by number, not name) in place.
with seed (number, drr_name, club_count, country, zone_number) as (
  values
    -- Zone 4
    (3011, 'TBD', 120, 'India', 4),
    (3012, 'Harshita Dhakad', 100, 'India', 4),
    (3040, 'Yashovardhan Kothari', 80, 'India', 4),
    (3053, 'Khushi Chauhan', 60, 'India', 4),
    (3055, 'Aneri Nilesh Bhatt', 70, 'India', 4),
    (3056, 'Aishwarya Singh', 50, 'India', 4),
    (3060, 'Bhavya Samirkumar Shah', 90, 'India', 4),
    (3070, 'Rohan Tuli', 60, 'India', 4),
    (3080, 'Manu Gupta', 50, 'India', 4),
    (3090, 'Kashish Narula', 40, 'India', 4),
    (3141, 'Shreehari Nair', 160, 'India', 4),
    (3142, 'Himanshu R Dapurkar', 120, 'India', 4),
    -- Zone 5
    (2982, 'M Manikandan', 60, 'India', 5),
    (3000, 'Harish Amudavel', 70, 'India', 5),
    (3203, 'Varun Kumar', 70, 'India', 5),
    (3204, 'Sooraj Babu Parambath', 60, 'India', 5),
    (3205, 'Namith Krishna', 50, 'India', 5),
    (3206, 'Vijay Vignesh V K', 80, 'India', 5),
    (3211, 'Muhammed Sha S L', 50, 'India', 5),
    (3212, 'Vigneshwaran Prabakaran', 40, 'India', 5),
    (3220, 'Jude Shannon Lucian', 120, 'Sri Lanka', 5),
    (3233, 'Harivignesh M', 50, 'India', 5),
    (3234, 'Vignesh Chandran', 70, 'India', 5),
    -- Zone 6
    (3030, 'Yogesh Ashok Jadhav', 80, 'India', 6),
    (3120, 'Garima Singh', 40, 'India', 6),
    (3240, 'Pintu Sharma', 30, 'India', 6),
    (3250, 'Sadashiv Khatri', 40, 'India', 6),
    (3261, 'Preeti Prangya Panda', 40, 'India', 6),
    (3262, 'Mukesh Kumar Samal', 50, 'India', 6),
    (3292, 'Prakash Gaire (Sharma)', 150, 'Nepal', 6),
    -- Zone 7
    (3020, 'Prabhu Kalyan Ratnala', 90, 'India', 7),
    (3131, 'Karishma Awari', 150, 'India', 7),
    (3132, 'Amit Pravin Bhosale', 80, 'India', 7),
    (3150, 'Sudheeshna Muthyapu', 180, 'India', 7),
    (3160, 'Managala Purushotham', 60, 'India', 7),
    (3170, 'Amey Mangesh Varerkar', 70, 'India', 7),
    (3181, 'Shree Raksha P P', 80, 'India', 7),
    (3182, 'Reshma Ramesh', 60, 'India', 7),
    (3191, 'Anirudh G Kulkarni', 100, 'India', 7),
    (3192, 'Sanjay R', 90, 'India', 7)
),
zone_lookup as (
  select id as zone_id, number as zone_number from public.zones where number in (4, 5, 6, 7)
)
update public.districts d
set name = 'RI District ' || s.number,
    zone_id = zl.zone_id,
    drr_name = s.drr_name,
    club_count = s.club_count,
    country = s.country
from seed s
join zone_lookup zl on zl.zone_number = s.zone_number
where substring(d.name from '\d{4}')::int = s.number;

-- Insert every seed district that had no existing row (38 of the 40).
with seed (number, drr_name, club_count, country, zone_number) as (
  values
    -- Zone 4
    (3011, 'TBD', 120, 'India', 4),
    (3012, 'Harshita Dhakad', 100, 'India', 4),
    (3040, 'Yashovardhan Kothari', 80, 'India', 4),
    (3053, 'Khushi Chauhan', 60, 'India', 4),
    (3055, 'Aneri Nilesh Bhatt', 70, 'India', 4),
    (3056, 'Aishwarya Singh', 50, 'India', 4),
    (3060, 'Bhavya Samirkumar Shah', 90, 'India', 4),
    (3070, 'Rohan Tuli', 60, 'India', 4),
    (3080, 'Manu Gupta', 50, 'India', 4),
    (3090, 'Kashish Narula', 40, 'India', 4),
    (3141, 'Shreehari Nair', 160, 'India', 4),
    (3142, 'Himanshu R Dapurkar', 120, 'India', 4),
    -- Zone 5
    (2982, 'M Manikandan', 60, 'India', 5),
    (3000, 'Harish Amudavel', 70, 'India', 5),
    (3203, 'Varun Kumar', 70, 'India', 5),
    (3204, 'Sooraj Babu Parambath', 60, 'India', 5),
    (3205, 'Namith Krishna', 50, 'India', 5),
    (3206, 'Vijay Vignesh V K', 80, 'India', 5),
    (3211, 'Muhammed Sha S L', 50, 'India', 5),
    (3212, 'Vigneshwaran Prabakaran', 40, 'India', 5),
    (3220, 'Jude Shannon Lucian', 120, 'Sri Lanka', 5),
    (3233, 'Harivignesh M', 50, 'India', 5),
    (3234, 'Vignesh Chandran', 70, 'India', 5),
    -- Zone 6
    (3030, 'Yogesh Ashok Jadhav', 80, 'India', 6),
    (3120, 'Garima Singh', 40, 'India', 6),
    (3240, 'Pintu Sharma', 30, 'India', 6),
    (3250, 'Sadashiv Khatri', 40, 'India', 6),
    (3261, 'Preeti Prangya Panda', 40, 'India', 6),
    (3262, 'Mukesh Kumar Samal', 50, 'India', 6),
    (3292, 'Prakash Gaire (Sharma)', 150, 'Nepal', 6),
    -- Zone 7
    (3020, 'Prabhu Kalyan Ratnala', 90, 'India', 7),
    (3131, 'Karishma Awari', 150, 'India', 7),
    (3132, 'Amit Pravin Bhosale', 80, 'India', 7),
    (3150, 'Sudheeshna Muthyapu', 180, 'India', 7),
    (3160, 'Managala Purushotham', 60, 'India', 7),
    (3170, 'Amey Mangesh Varerkar', 70, 'India', 7),
    (3181, 'Shree Raksha P P', 80, 'India', 7),
    (3182, 'Reshma Ramesh', 60, 'India', 7),
    (3191, 'Anirudh G Kulkarni', 100, 'India', 7),
    (3192, 'Sanjay R', 90, 'India', 7)
),
zone_lookup as (
  select id as zone_id, number as zone_number from public.zones where number in (4, 5, 6, 7)
)
insert into public.districts (name, zone_id, drr_name, club_count, country)
select 'RI District ' || s.number, zl.zone_id, s.drr_name, s.club_count, s.country
from seed s
join zone_lookup zl on zl.zone_number = s.zone_number
where not exists (
  select 1 from public.districts d where substring(d.name from '\d{4}')::int = s.number
);
