import { beforeAll, describe, expect, it } from 'vitest';
import type { PGlite } from '@electric-sql/pglite';
import { as, createDb } from './supabase-stub';

const A = '33333333-3333-4333-8333-333333333333';
const B = '44444444-4444-4444-8444-444444444444';
const h = (c: string) => c.repeat(64);
let db: PGlite;

beforeAll(async () => {
  db = await createDb();
  await db.query(`insert into auth.users (id) values ($1), ($2)`, [A, B]);
  // Shared intelligence written by the service role (bypasses RLS here as superuser).
  await db.query(`insert into public.entities (id, owner_id, entity_type, canonical_value, value_sha256, display_label) values
    ('aaaaaaaa-0000-4000-8000-000000000001', null, 'organisation', 'hmrc', $1, 'HMRC'),
    ('aaaaaaaa-0000-4000-8000-000000000002', null, 'domain', 'bad.example', $2, 'bad[.]example')`, [h('1'), h('2')]);
  await db.query(`insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, confidence, verification, assertion) values
    (null, 'aaaaaaaa-0000-4000-8000-000000000002', 'IMPERSONATES', 'aaaaaaaa-0000-4000-8000-000000000001', 'src.verity.rules', 'medium', 'inferred', 'inference')`);
}, 60_000);

describe('Trust Graph schema and tenant isolation', () => {
  it('v2 tables exist with RLS enabled', async () => {
    const res = await db.query<{ relname: string; relrowsecurity: boolean }>(`select relname, relrowsecurity from pg_class where relname in ('entities','entity_relationships','assessments','findings','campaigns','submissions','outbox_events','sources','action_plans')`);
    expect(res.rows).toHaveLength(9);
    for (const r of res.rows) expect(r.relrowsecurity, r.relname).toBe(true);
  });
  it('users write their own graph; others cannot see it', async () => {
    await as(db, A, async (q) => {
      const [m] = await q<{ id: string }>(`insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label) values ($1, 'message', 'msg', $2, 'My message') returning id`, [A, h('3')]);
      await q(`insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, confidence, verification, assertion, valid_until) values ($1, $2, 'CLAIMS_TO_REPRESENT', 'aaaaaaaa-0000-4000-8000-000000000001', 'src.verity.rules', 'medium', 'unverified', 'claim', now() + interval '30 days')`, [A, m!.id]);
      await q(`insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, confidence, verification, assertion, valid_until) values ($1, $2, 'CONTAINS', 'aaaaaaaa-0000-4000-8000-000000000002', 'src.verity.rules', 'high', 'observed', 'observation', now() - interval '1 day')`, [A, m!.id]);
      const current = await q(`select * from public.current_relationships($1)`, [m!.id]);
      expect(current).toHaveLength(1); // the expired CONTAINS edge is excluded
    });
    await as(db, B, async (q) => {
      expect(await q(`select * from public.entities where owner_id is not null`)).toHaveLength(0);
      expect(await q(`select * from public.entity_relationships where owner_id is not null`)).toHaveLength(0);
    });
  });
  it('shared intelligence is readable only when verified; inferred shared edges stay hidden', async () => {
    await as(db, B, async (q) => {
      expect(await q(`select * from public.entities where owner_id is null`)).toHaveLength(2);
      expect(await q(`select * from public.entity_relationships where owner_id is null`)).toHaveLength(0);
    });
  });
  it('users cannot write shared intelligence, mint verified facts or store claims as verified', async () => {
    await expect(as(db, A, (q) => q(`insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label) values (null, 'domain', 'x', $1, 'x')`, [h('4')]))).rejects.toThrow(/row-level security/);
    await expect(
      as(db, A, async (q) => {
        const [m] = await q<{ id: string }>(`insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label) values ($1, 'message', 'm2', $2, 'm2') returning id`, [A, h('5')]);
        await q(`insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, confidence, verification, assertion) values ($1, $2, 'IMPERSONATES', 'aaaaaaaa-0000-4000-8000-000000000001', 'src.verity.rules', 'high', 'verified', 'fact')`, [A, m!.id]);
      }),
    ).rejects.toThrow(/row-level security/);
    await expect(db.query(`insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, confidence, verification, assertion) values (null, 'aaaaaaaa-0000-4000-8000-000000000002', 'CLAIMS_TO_REPRESENT', 'aaaaaaaa-0000-4000-8000-000000000001', 'src.verity.rules', 'high', 'verified', 'claim')`)).rejects.toThrow(/claims_are_not_facts/);
  });
  it('user cannot link their graph to another tenant\'s entities', async () => {
    const [bEnt] = await as(db, B, (q) => q<{ id: string }>(`insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label) values ($1, 'phone', '07700', $2, 'phone') returning id`, [B, h('6')]));
    await expect(
      as(db, A, async (q) => {
        const [m] = await q<{ id: string }>(`insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label) values ($1, 'message', 'm3', $2, 'm3') returning id`, [A, h('7')]);
        await q(`insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, confidence, verification, assertion) values ($1, $2, 'CONTAINS', $3, 'src.verity.rules', 'high', 'observed', 'observation')`, [A, m!.id, bEnt!.id]);
      }),
    ).rejects.toThrow(/row-level security/);
  });
  it('assessments enforce the non-probability label and findings must reference evidence and sources', async () => {
    await as(db, A, async (q) => {
      const [a] = await q<{ id: string }>(`insert into public.assessments (status, verdict, risk_score, confidence, severity, source_reliability, freshness, summary, engine_versions) values ('completed','high_risk',80,'medium','critical','medium','current','x','{"policy":"2.0.0","rules":"r","model":"none"}') returning id`);
      await expect(q(`insert into public.findings (assessment_id, signal_id, category, description, strength, evidence_refs, source_ids, confidence, freshness, assertion, rule_version, observed_at) values ($1,'s','other','d','weak','{}','{src.verity.rules}','low','current','observation','r',now())`, [a!.id])).rejects.toThrow(/findings_evidence_refs_check/);
    });
    await expect(as(db, A, (q) => q(`insert into public.assessments (status, verdict, risk_score, risk_score_label, confidence, severity, source_reliability, freshness, summary, engine_versions) values ('completed','high_risk',80,'probability','medium','critical','medium','current','x','{"policy":"2","rules":"r","model":"none"}')`))).rejects.toThrow(/risk_score_label/);
  });
  it('user campaign candidates cannot self-confirm', async () => {
    await expect(as(db, A, (q) => q(`insert into public.campaigns (owner_id, label, status, member_check_ids, first_seen, last_seen, reason) values ($1, 'x', 'confirmed', array[gen_random_uuid(), gen_random_uuid()], now(), now(), 'r')`, [A]))).rejects.toThrow(/user_campaigns_cannot_self_confirm/);
  });
  it('v1 verdicts are rejected after the v2 migration', async () => {
    await expect(as(db, A, (q) => q(`insert into public.checks (redacted_input, input_type, verdict, score_band, explanation) values ('x','text','likely_malicious','high','{}')`))).rejects.toThrow(/checks_verdict_check/);
  });
});
