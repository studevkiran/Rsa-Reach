// Netlify build step: writes public/config.js from environment variables
// (Site settings > Environment variables in the Netlify dashboard), so
// the anon key never lives in the repo. Fails the build loudly rather
// than shipping a site with no Supabase config if the vars are missing.
// Never log the actual values — only success/failure.
const fs = require('fs');

const url = process.env.SUPABASE_URL;
const key = process.env.SUPABASE_ANON_KEY;

if (!url || !key) {
  console.error('Missing SUPABASE_URL or SUPABASE_ANON_KEY');
  process.exit(1);
}

const config = `window.__ENV = {
  SUPABASE_URL: "${url}",
  SUPABASE_ANON_KEY: "${key}",
};`;

fs.writeFileSync('public/config.js', config);
console.log('✓ Config written to public/config.js');
