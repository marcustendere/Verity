import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEMO_ADVISORIES, OFFICIAL_ADVISORIES, PATTERN_LIBRARY } from '@verity/core';
import { createDb } from './supabase-stub';

describe('seed data', () => {
  it('applies on top of migrations and labels demo rows', async () => {
    const db = await createDb();
    await db.exec(readFileSync(join(__dirname, '../../supabase/seed/seed.sql'), 'utf8'));
    const rows = (await db.query<{ id: string; is_demo: boolean; source_quality: string }>('select id, is_demo, source_quality from public.threat_advisories')).rows;
    expect(rows.map((r) => r.id).sort()).toEqual([...OFFICIAL_ADVISORIES, ...DEMO_ADVISORIES].map((a) => a.id).sort());
    for (const r of rows) expect(r.is_demo).toBe(r.source_quality === 'demo');
    const pats = (await db.query<{ id: string }>('select id from public.patterns')).rows.map((r) => r.id).sort();
    expect(pats).toEqual(PATTERN_LIBRARY.map((p) => p.id).sort());
  });
});
