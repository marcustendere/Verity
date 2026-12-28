import { beforeAll, describe, expect, it } from 'vitest';
import type { PGlite } from '@electric-sql/pglite';
import { as, createDb } from './supabase-stub';

const U = '55555555-5555-4555-8555-555555555555';
const h = (c: string) => c.repeat(64);
let db: PGlite;

beforeAll(async () => {
  db = await createDb();
  await db.query(`insert into auth.users (id) values ($1)`, [U]);
}, 60_000);

describe('intel feeds migration', () => {
  it('registers feed sources with licence policy', async () => {
    const r = await db.query<{ id: string; use_policy: string }>(`select id, use_policy from public.sources where kind in ('indicator_feed','advisory_feed','ct_log','registry_lookup') order by id`);
    expect(r.rows.map((x) => x.id)).toContain('src.feed.phishstats');
    expect(r.rows.find((x) => x.id === 'src.feed.fca-warnings')!.use_policy).toBe('needs_agreement');
  });
  it('upserts observations by (source, type, hash) and refuses early-warning items that claim to be verified', async () => {
    const ins = `insert into public.intelligence_observations (indicator_type, indicator_hash, source_id, verdict, confidence_label, expires_at, category, assertion)
      values ('url', $1, 'src.feed.phishstats', 'suspicious', 'low', now() + interval '1 day', 'phishing', 'allegation')
      on conflict (source_id, indicator_type, indicator_hash) do update set confidence_label = 'medium'`;
    await db.query(ins, [h('a')]);
    await db.query(ins, [h('a')]);
    const r = await db.query<{ n: number; c: string }>(`select count(*)::int as n, max(confidence_label) as c from public.intelligence_observations where indicator_hash = $1`, [h('a')]);
    expect(r.rows[0]).toEqual({ n: 1, c: 'medium' });
    await expect(db.query(`insert into public.intelligence_observations (indicator_type, indicator_hash, source_id, verdict, confidence_label, expires_at, category, assertion) values ('domain', $1, 'src.ct.letsencrypt-sycamore', 'suspicious', 'low', now() + interval '1 day', 'lookalike_precampaign', 'verified')`, [h('b')])).rejects.toThrow(/early_warning_is_inference/);
  });
  it('links lookalikes into the shared Trust Graph as expiring low-confidence inferences, idempotently', async () => {
    const items = JSON.stringify([{ domain: 'evri-parcel-uk.example', domain_sha256: h('c'), brand_id: 'evri', source_id: 'src.ct.letsencrypt-sycamore', observed_at: new Date().toISOString(), valid_until: new Date(Date.now() + 86_400_000).toISOString() }]);
    const r1 = await db.query<{ n: number }>(`select public.intel_link_lookalikes($1::jsonb) as n`, [items]);
    const r2 = await db.query<{ n: number }>(`select public.intel_link_lookalikes($1::jsonb) as n`, [items]);
    expect([r1.rows[0]!.n, r2.rows[0]!.n]).toEqual([1, 0]);
    const rel = await db.query<{ assertion: string; verification: string; confidence: string }>(`select assertion, verification, confidence from public.entity_relationships where predicate = 'IMPERSONATES' and source_id = 'src.ct.letsencrypt-sycamore'`);
    expect(rel.rows).toEqual([{ assertion: 'inference', verification: 'inferred', confidence: 'low' }]);
    // Users never see unverified shared edges (existing v2 RLS rule).
    await as(db, U, async (q) => {
      expect(await q(`select * from public.entity_relationships where source_id = 'src.ct.letsencrypt-sycamore'`)).toHaveLength(0);
    });
  });
  it('corroborates a lookalike that a feed also lists, and expires past-TTL rows', async () => {
    await db.query(`insert into public.intelligence_observations (indicator_type, indicator_hash, source_id, verdict, confidence_label, expires_at, category, assertion, display_value) values ('domain', $1, 'src.ct.letsencrypt-sycamore', 'suspicious', 'low', now() + interval '1 day', 'lookalike_precampaign', 'inference', 'x[.]example')`, [h('d')]);
    await db.query(`insert into public.intelligence_observations (indicator_type, indicator_hash, source_id, verdict, confidence_label, expires_at, category, assertion, domain_hash) values ('url', $1, 'src.feed.phishstats', 'malicious', 'medium', now() + interval '1 day', 'phishing', 'allegation', $2)`, [h('e'), h('d')]);
    const c = await db.query<{ n: number }>(`select public.intel_corroborate() as n`);
    expect(c.rows[0]!.n).toBe(1);
    await db.query(`insert into public.intelligence_observations (indicator_type, indicator_hash, source_id, verdict, confidence_label, expires_at) values ('url', $1, 'src.feed.phishstats', 'suspicious', 'low', now() - interval '1 hour')`, [h('f')]);
    const e = await db.query<{ r: { observations: number } }>(`select public.intel_expire(now()) as r`);
    expect(e.rows[0]!.r.observations).toBe(1);
  });
  it('users can read advisories and scenarios but not observations or job logs', async () => {
    await db.query(`insert into public.intel_advisories (id, source_id, title, link, published_at, retrieved_at, expires_at, summary) values ('a1', 'src.feed.govuk-news', 'T', 'https://www.gov.uk/x', now(), now(), now() + interval '1 day', 'S')`);
    await db.query(`insert into public.intel_job_runs (job, started_at, finished_at, outcome) values ('ingest', now(), now(), 'success')`);
    await as(db, U, async (q) => {
      expect(await q(`select * from public.intel_advisories`)).toHaveLength(1);
      expect(await q(`select * from public.intelligence_observations`)).toHaveLength(0);
      expect(await q(`select * from public.intel_job_runs`)).toHaveLength(0);
    });
    await expect(as(db, U, (q) => q(`select public.intel_expire(now())`))).rejects.toThrow(/permission denied/);
  });
});
