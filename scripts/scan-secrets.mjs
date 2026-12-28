#!/usr/bin/env node
// Lightweight secret scanner for tracked files. CI fails if anything looks like a live credential.
import { execSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const PATTERNS = [
  [/sk_live_[0-9a-zA-Z]{16,}/, 'Stripe live key'],
  [/sk-[A-Za-z0-9]{32,}/, 'OpenAI-style key'],
  [/AIza[0-9A-Za-z_-]{35}/, 'Google API key'],
  [/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}/, 'JWT (possible Supabase key)'],
  [/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/, 'Private key'],
  [/AKIA[0-9A-Z]{16}/, 'AWS access key'],
  [/ghp_[0-9A-Za-z]{36}/, 'GitHub token'],
];
const files = execSync('git ls-files', { encoding: 'utf8' }).split('\n').filter((f) => f && !/(pnpm-lock\.yaml|\.png|\.jpg|\.ico)$/.test(f));
let found = 0;
for (const f of files) {
  let text;
  try { text = readFileSync(f, 'utf8'); } catch { continue; }
  for (const [re, name] of PATTERNS) {
    if (re.test(text)) { console.error(`✗ ${name} pattern in ${f}`); found++; }
  }
  if (/^\.env(\..*)?$/.test(f.split('/').pop()) && !f.endsWith('.env.example')) { console.error(`✗ committed env file: ${f}`); found++; }
}
if (found) process.exit(1);
console.info(`✓ secret scan: ${files.length} tracked files, no credential patterns found`);
