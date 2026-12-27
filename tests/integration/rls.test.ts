import { beforeAll, describe, expect, it } from 'vitest';
import type { PGlite } from '@electric-sql/pglite';
import { createHash } from 'node:crypto';
import { as, createDb } from './supabase-stub';

const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';
let db: PGlite;
let incidentA: string;

beforeAll(async () => {
  db = await createDb();
  await db.query(`insert into auth.users (id, email) values ($1, 'a@example.test'), ($2, 'b@example.test')`, [A, B]);
  incidentA = await as(db, A, async (q) => {
    const [row] = await q<{ id: string }>(`insert into public.incidents (title, incident_type) values ('Fake parcel text', 'phishing_message') returning id`);
    await q(`insert into public.incident_events (incident_id, event_type, details) values ($1, 'created', '{}')`, [row!.id]);
    await q(`insert into public.checks (redacted_input, input_type, verdict, score_band, explanation) values ('x', 'text', 'likely_malicious', 'high', '{}')`);
    return row!.id;
  });
}, 60_000);

describe('migrations', () => {
  it('apply cleanly and enable RLS on every public table', async () => {
    const res = await db.query<{ relname: string; relrowsecurity: boolean }>(
      `select c.relname, c.relrowsecurity from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'public' and c.relkind = 'r'`,
    );
    expect(res.rows.length).toBeGreaterThanOrEqual(15);
    for (const r of res.rows) expect(r.relrowsecurity, r.relname).toBe(true);
  });
});

describe('cross-user isolation (RLS negative tests)', () => {
  it('user B cannot read user A incidents, events or checks', async () => {
    await as(db, B, async (q) => {
      expect(await q(`select * from public.incidents`)).toHaveLength(0);
      expect(await q(`select * from public.incident_events`)).toHaveLength(0);
      expect(await q(`select * from public.checks`)).toHaveLength(0);
    });
    await as(db, A, async (q) => {
      expect(await q(`select * from public.incidents`)).toHaveLength(1);
    });
  });
  it('user B cannot update or delete user A incident (zero rows affected)', async () => {
    await as(db, B, async (q) => {
      await q(`update public.incidents set title = 'hacked' where id = $1`, [incidentA]);
      await q(`delete from public.incidents where id = $1`, [incidentA]);
    });
    const [row] = await as(db, A, (q) => q<{ title: string }>(`select title from public.incidents where id = $1`, [incidentA]));
    expect(row!.title).toBe('Fake parcel text');
  });
  it('user B cannot add timeline events or evidence to user A incident', async () => {
    await expect(as(db, B, (q) => q(`insert into public.incident_events (incident_id, event_type) values ($1, 'note')`, [incidentA]))).rejects.toThrow(/row-level security/);
    await expect(
      as(db, B, (q) =>
        q(`insert into public.evidence_items (incident_id, file_name, storage_path, media_type, file_size, sha256) values ($1, 'x.png', $2, 'image/png', 10, $3)`, [incidentA, `${B}/x.png`, 'a'.repeat(64)]),
      ),
    ).rejects.toThrow(/row-level security/);
  });
  it('users cannot create records owned by someone else', async () => {
    await expect(as(db, B, (q) => q(`insert into public.incidents (owner_id, title, incident_type) values ($1, 'spoof', 'other')`, [A]))).rejects.toThrow(/row-level security/);
  });
  it('evidence storage paths must be scoped to the owner', async () => {
    await expect(
      as(db, A, (q) =>
        q(`insert into public.evidence_items (incident_id, file_name, storage_path, media_type, file_size, sha256) values ($1, 'x.png', $2, 'image/png', 10, $3)`, [incidentA, `${B}/x.png`, 'a'.repeat(64)]),
      ),
    ).rejects.toThrow(/evidence_path_scoped/);
    await as(db, A, (q) =>
      q(`insert into public.evidence_items (incident_id, file_name, storage_path, media_type, file_size, sha256) values ($1, 'x.png', $2, 'image/png', 10, $3)`, [incidentA, `${A}/${incidentA}/x.png`, 'a'.repeat(64)]),
    );
    await as(db, B, async (q) => expect(await q(`select * from public.evidence_items`)).toHaveLength(0));
  });
  it('storage objects in the evidence bucket are private to their owner', async () => {
    await as(db, A, (q) => q(`insert into storage.objects (bucket_id, name, owner) values ('evidence', $1, $2)`, [`${A}/${incidentA}/x.png`, A]));
    await expect(as(db, B, (q) => q(`insert into storage.objects (bucket_id, name, owner) values ('evidence', $1, $2)`, [`${A}/evil.png`, B]))).rejects.toThrow(/row-level security/);
    await as(db, B, async (q) => expect(await q(`select * from storage.objects`)).toHaveLength(0));
    await as(db, null, async (q) => expect(await q(`select * from storage.objects`)).toHaveLength(0));
    const [bucket] = (await db.query<{ public: boolean }>(`select public from storage.buckets where id = 'evidence'`)).rows;
    expect(bucket!.public).toBe(false);
  });
  it('timeline and audit log are append-only for clients', async () => {
    await expect(as(db, A, (q) => q(`update public.incident_events set details = '{"x":1}'`))).rejects.toThrow(/permission denied/);
    await expect(as(db, A, (q) => q(`delete from public.incident_events`))).rejects.toThrow(/permission denied/);
    await as(db, A, (q) => q(`insert into public.audit_events (action, resource_type, outcome) values ('test', 'incident', 'success')`));
    await expect(as(db, A, (q) => q(`delete from public.audit_events`))).rejects.toThrow(/permission denied/);
  });
  it('anonymous users can read advisories but nothing user-owned', async () => {
    await db.query(`insert into public.threat_advisories (id, title, body, channel, source_name, source_quality, retrieved_at, is_demo) values ('t1', 'T', 'B', 'sms', 'Demo', 'demo', now(), true)`);
    await as(db, null, async (q) => {
      expect(await q(`select * from public.threat_advisories`)).toHaveLength(1);
      expect(await q(`select * from public.incidents`)).toHaveLength(0);
    });
  });
  it('demo advisories must be labelled as demo', async () => {
    await expect(db.query(`insert into public.threat_advisories (id, title, body, channel, source_name, source_quality, retrieved_at, is_demo) values ('t2', 'T', 'B', 'sms', 'X', 'official', now(), true)`)).rejects.toThrow(/demo_is_labelled/);
  });
  it('admin table is invisible to clients and is_admin() is false for normal users', async () => {
    await db.query(`insert into public.admin_users (user_id, role) values ($1, 'superadmin')`, [A]);
    await as(db, B, async (q) => {
      expect(await q(`select * from public.admin_users`)).toHaveLength(0);
      expect((await q<{ is_admin: boolean }>(`select public.is_admin()`))[0]!.is_admin).toBe(false);
    });
    await as(db, A, async (q) => expect((await q<{ is_admin: boolean }>(`select public.is_admin()`))[0]!.is_admin).toBe(true));
  });
  it('intelligence observations are service-role only', async () => {
    await as(db, A, async (q) => expect(await q(`select * from public.intelligence_observations`)).toHaveLength(0));
  });
});

describe('family protection', () => {
  it('requires a valid invitation, records consent, shares only granted scopes and stops after revocation', async () => {
    const token = 'family-invite-token-0123456789abcdef';
    const hash = createHash('sha256').update(token).digest('hex');
    const groupId = await as(db, A, async (q) => {
      const [g] = await q<{ id: string }>(`insert into public.family_groups (name) values ('Tendere family') returning id`);
      await q(`insert into public.family_invitations (group_id, invitee_label, role, scopes, token_hash) values ($1, 'Mum', 'member', array['high_risk_alerts'], $2)`, [g!.id, hash]);
      return g!.id;
    });
    // B cannot join by inserting a membership directly.
    await expect(as(db, B, (q) => q(`insert into public.family_memberships (group_id, user_id, role, scopes, consented_at) values ($1, $2, 'member', '{}', now())`, [groupId, B]))).rejects.toThrow(/permission denied/);
    await expect(as(db, B, (q) => q(`select public.accept_family_invitation('wrong-token-wrong-token')`))).rejects.toThrow(/invalid or expired/);
    await as(db, B, (q) => q(`select public.accept_family_invitation($1)`, [token]));
    await expect(as(db, B, (q) => q(`select public.accept_family_invitation($1)`, [token]))).rejects.toThrow(/invalid or expired/);
    await as(db, B, async (q) => {
      await q(`insert into public.checks (redacted_input, input_type, verdict, score_band, explanation) values ('secret content', 'text', 'likely_malicious', 'high', '{"summary":"secret"}')`);
      await q(`insert into public.incidents (title, incident_type) values ('B private incident', 'other')`);
      const consents = await q(`select purpose from public.user_consents`);
      expect(consents).toEqual([{ purpose: 'family_sharing' }]);
    });
    const summaries = await as(db, A, (q) => q<Record<string, unknown>>(`select * from public.family_member_summaries($1)`, [groupId]));
    expect(summaries).toHaveLength(1);
    expect(summaries[0]!.high_risk_checks_30d).toBe(1);
    expect(summaries[0]!.open_incidents).toBeNull(); // incident_status scope not granted
    expect(JSON.stringify(summaries)).not.toContain('secret');
    // A still cannot read B's rows directly.
    await as(db, A, async (q) => expect(await q(`select * from public.checks where owner_id = $1`, [B])).toHaveLength(0));
    // B cannot escalate their own scopes.
    await expect(as(db, B, (q) => q(`update public.family_memberships set scopes = array['high_risk_alerts','incident_status'] where user_id = $1`, [B]))).rejects.toThrow(/permission denied/);
    // B revokes; A loses visibility.
    await as(db, B, (q) => q(`update public.family_memberships set revoked_at = now() where user_id = $1 and group_id = $2`, [B, groupId]));
    expect(await as(db, A, (q) => q(`select * from public.family_member_summaries($1)`, [groupId]))).toHaveLength(0);
    // B (non-owner) gets nothing from the summary function.
    expect(await as(db, B, (q) => q(`select * from public.family_member_summaries($1)`, [groupId]))).toHaveLength(0);
  });
});
