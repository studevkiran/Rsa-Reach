// Netlify build step: writes public/config.js from environment variables
// (Site settings > Environment variables in the Netlify dashboard), so
// the anon key never lives in the repo. Fails the build loudly rather
// than shipping a site with no Supabase config if the vars are missing.
const fs = require("fs");
const path = require("path");

const { SUPABASE_URL, SUPABASE_ANON_KEY } = process.env;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  console.error(
    "Missing SUPABASE_URL or SUPABASE_ANON_KEY environment variable — set these in Netlify (Site settings > Environment variables) before deploying."
  );
  process.exit(1);
}

const contents = `window.__ENV = {
  SUPABASE_URL: ${JSON.stringify(SUPABASE_URL)},
  SUPABASE_ANON_KEY: ${JSON.stringify(SUPABASE_ANON_KEY)},
};
`;

const outPath = path.join(__dirname, "..", "public", "config.js");
fs.writeFileSync(outPath, contents);
console.log(`Wrote ${outPath}`);
