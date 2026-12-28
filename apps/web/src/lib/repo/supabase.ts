import type { SupabaseClient } from '@supabase/supabase-js';
import { DEFAULT_SETTINGS, type TrustGraph, type CaseworkerState, type CheckRecord, type EvidenceItem, type FamilyScope, type Incident, type IncidentEvent, type Settings } from '@verity/core';
import { randomToken, safeFileName, sha256Hex } from '@verity/security';
import type { AuditView, CreateIncidentInput, EventType, EvidenceUpload, FamilyOverview, NewCheck, Repository, UpdateIncidentInput } from './types';

/**
 * Production repository backed by Supabase. Uses the signed-in user's JWT, so
 * Postgres RLS enforces ownership on every query. The service-role client is
 * used ONLY for account deletion (auth.admin) and is never sent to browsers.
 * Live behaviour requires a configured Supabase project (see docs/DEPLOYMENT.md).
 */
type Row = Record<string, unknown>;

const toIncident = (r: Row): Incident => ({
  id: r.id as string, ownerId: r.owner_id as string, title: r.title as string, incidentType: r.incident_type as Incident['incidentType'],
  status: r.status as Incident['status'], severity: r.severity as Incident['severity'], summary: (r.summary as string) ?? '',
  createdAt: r.created_at as string, updatedAt: r.updated_at as string,
});
const toCheck = (r: Row): CheckRecord => ({
  id: r.id as string, ownerId: r.owner_id as string, incidentId: (r.incident_id as string) ?? null, inputType: r.input_type as CheckRecord['inputType'],
  redactedInput: r.redacted_input as string, verdict: r.verdict as CheckRecord['verdict'], status: (r.status as CheckRecord['status']) ?? 'completed', confidence: (r.confidence as CheckRecord['confidence']) ?? 'low', severity: (r.severity as CheckRecord['severity']) ?? 'low',
  explanation: r.explanation as CheckRecord['explanation'], createdAt: r.created_at as string,
});
const toEvent = (r: Row): IncidentEvent => ({
  id: r.id as string, incidentId: r.incident_id as string, actorId: r.actor_id as string, eventType: r.event_type as IncidentEvent['eventType'],
  details: (r.details as Record<string, unknown>) ?? {}, createdAt: r.created_at as string,
});
const toEvidence = (r: Row): EvidenceItem => ({
  id: r.id as string, ownerId: r.owner_id as string, incidentId: r.incident_id as string, fileName: r.file_name as string, storagePath: r.storage_path as string,
  mediaType: r.media_type as string, fileSize: Number(r.file_size), sha256: r.sha256 as string, createdAt: r.created_at as string, deletedAt: (r.deleted_at as string) ?? null,
});

function must<T>(res: { data: T; error: { message: string } | null }): T {
  if (res.error) throw new Error(`database: ${res.error.message}`);
  return res.data;
}

export class SupabaseRepository implements Repository {
  readonly kind = 'supabase' as const;
  constructor(private db: SupabaseClient, private uid: string, private admin: SupabaseClient | null) {}

  async getSettings(): Promise<Settings> {
    const [s, p] = await Promise.all([
      this.db.from('user_settings').select('*').eq('user_id', this.uid).maybeSingle(),
      this.db.from('profiles').select('*').eq('id', this.uid).maybeSingle(),
    ]);
    const r = (s.data ?? {}) as Row;
    const pr = (p.data ?? {}) as Row;
    return {
      ...DEFAULT_SETTINGS,
      displayName: (pr.display_name as string) ?? '',
      locale: (pr.locale as string) ?? 'en-GB',
      ...(s.data ? { storeChecks: r.store_checks as boolean, retentionDays: r.retention_days as Settings['retentionDays'], notifyHighRisk: r.notify_high_risk as boolean, notifyRadar: r.notify_radar as boolean, onboarded: r.onboarded as boolean } : {}),
    };
  }
  async updateSettings(patch: Partial<Settings>) {
    if (patch.displayName !== undefined || patch.locale !== undefined) {
      must(await this.db.from('profiles').upsert({ id: this.uid, ...(patch.displayName !== undefined ? { display_name: patch.displayName } : {}), ...(patch.locale ? { locale: patch.locale } : {}) }));
    }
    const s: Row = { user_id: this.uid };
    if (patch.storeChecks !== undefined) s.store_checks = patch.storeChecks;
    if (patch.retentionDays !== undefined) s.retention_days = patch.retentionDays;
    if (patch.notifyHighRisk !== undefined) s.notify_high_risk = patch.notifyHighRisk;
    if (patch.notifyRadar !== undefined) s.notify_radar = patch.notifyRadar;
    if (patch.onboarded !== undefined) s.onboarded = patch.onboarded;
    if (Object.keys(s).length > 1) must(await this.db.from('user_settings').upsert(s));
    if (patch.storeChecks !== undefined) {
      must(await this.db.from('user_consents').insert({ user_id: this.uid, purpose: 'store_checks', version: 'v1', revoked_at: patch.storeChecks ? null : new Date().toISOString() }));
    }
    return this.getSettings();
  }

  async saveCheck(input: NewCheck) {
    const row = must(
      await this.db.from('checks').insert({
        owner_id: this.uid, incident_id: input.incidentId, input_type: input.inputType, redacted_input: input.redactedInput, verdict: input.verdict,
        status: input.status, confidence: input.confidence, severity: input.severity, explanation: input.explanation, expires_at: new Date(Date.now() + input.retentionDays * 86_400_000).toISOString(),
      }).select('*').single(),
    );
    const check = toCheck(row as Row);
    await this.persistAssessment(check);
    return check;
  }
  /** Writes the structured assessment and its findings (v2 tables). Failures do not block the check. */
  private async persistAssessment(check: CheckRecord) {
    const a = check.explanation;
    const ins = await this.db.from('assessments').insert({ owner_id: this.uid, check_id: check.id, status: a.status, verdict: a.verdict, risk_score: a.riskScore, confidence: a.confidence, severity: a.severity, source_reliability: a.sourceReliability, freshness: a.freshness, summary: a.summary.slice(0, 1000), engine_versions: a.engineVersions }).select('id').single();
    if (ins.error || !ins.data) return;
    const aid = (ins.data as Row).id as string;
    await this.db.from('outbox_events').insert({ owner_id: this.uid, event_type: 'assessment.updated', payload: { assessmentId: aid, checkId: check.id, verdict: a.verdict, status: a.status } });
    if (a.findings.length) {
      await this.db.from('findings').insert(a.findings.map((f) => ({ assessment_id: aid, owner_id: this.uid, signal_id: f.signalId, category: f.category, description: f.description.slice(0, 1000), strength: f.strength, evidence_refs: f.evidenceIds, source_ids: f.sourceIds, confidence: f.confidence, freshness: f.freshness, assertion: f.assertion, rule_version: f.ruleVersion, observed_at: f.observedAt, expires_at: f.expiresAt })));
    }
  }
  async listChecks(limit = 50) {
    return (must(await this.db.from('checks').select('*').gt('expires_at', new Date().toISOString()).order('created_at', { ascending: false }).limit(limit)) as Row[]).map(toCheck);
  }
  async updateCheckAssessment(id: string, a: CheckRecord['explanation']) {
    const r = await this.db.from('checks').update({ verdict: a.verdict, status: a.status, confidence: a.confidence, severity: a.severity, explanation: a }).eq('id', id).select('id');
    if (r.error || !r.data?.length) return false;
    const check = await this.getCheck(id);
    if (check) await this.persistAssessment(check);
    return true;
  }
  async getCheck(id: string) {
    const r = must(await this.db.from('checks').select('*').eq('id', id).maybeSingle());
    return r ? toCheck(r as Row) : null;
  }
  async deleteCheck(id: string) {
    const r = must(await this.db.from('checks').delete().eq('id', id).select('id'));
    return (r as Row[]).length > 0;
  }

  async createIncident(input: CreateIncidentInput) {
    const row = must(await this.db.from('incidents').insert({ owner_id: this.uid, title: input.title, incident_type: input.incidentType, summary: input.summary ?? '', severity: input.severity ?? 'medium' }).select('*').single());
    const inc = toIncident(row as Row);
    await this.addEvent(inc.id, 'created', { title: inc.title });
    return inc;
  }
  async listIncidents() {
    return (must(await this.db.from('incidents').select('*').order('updated_at', { ascending: false })) as Row[]).map(toIncident);
  }
  async getIncident(id: string) {
    const r = must(await this.db.from('incidents').select('*').eq('id', id).maybeSingle());
    return r ? toIncident(r as Row) : null;
  }
  async updateIncident(id: string, patch: UpdateIncidentInput) {
    const before = await this.getIncident(id);
    if (!before) return null;
    const r = must(await this.db.from('incidents').update(Object.fromEntries(Object.entries({ title: patch.title, status: patch.status, severity: patch.severity, summary: patch.summary }).filter(([, v]) => v !== undefined))).eq('id', id).select('*').maybeSingle());
    if (!r) return null;
    if (patch.status && patch.status !== before.status) await this.addEvent(id, 'status_changed', { from: before.status, to: patch.status });
    else await this.addEvent(id, 'updated', { fields: Object.keys(patch) });
    return toIncident(r as Row);
  }
  async deleteIncident(id: string) {
    const ev = await this.listEvidence(id);
    if (ev.length) await this.db.storage.from('evidence').remove(ev.map((e) => e.storagePath));
    const r = must(await this.db.from('incidents').delete().eq('id', id).select('id'));
    return (r as Row[]).length > 0;
  }
  async addEvent(incidentId: string, eventType: EventType, details: Record<string, unknown>) {
    const r = await this.db.from('incident_events').insert({ incident_id: incidentId, actor_id: this.uid, event_type: eventType, details }).select('*').maybeSingle();
    if (r.error || !r.data) return null;
    await this.db.from('incidents').update({ updated_at: new Date().toISOString() }).eq('id', incidentId);
    return toEvent(r.data as Row);
  }
  async listEvents(incidentId: string) {
    return (must(await this.db.from('incident_events').select('*').eq('incident_id', incidentId).order('created_at')) as Row[]).map(toEvent);
  }
  async linkCheck(incidentId: string, checkId: string) {
    const r = await this.db.from('checks').update({ incident_id: incidentId }).eq('id', checkId).select('verdict').maybeSingle();
    if (r.error || !r.data) return false;
    await this.addEvent(incidentId, 'check_linked', { checkId, verdict: (r.data as Row).verdict });
    return true;
  }
  async listChecksForIncident(incidentId: string) {
    return (must(await this.db.from('checks').select('*').eq('incident_id', incidentId)) as Row[]).map(toCheck);
  }

  async addEvidence(incidentId: string, file: EvidenceUpload) {
    if (!(await this.getIncident(incidentId))) return null;
    const id = globalThis.crypto.randomUUID();
    const path = `${this.uid}/${incidentId}/${id}-${safeFileName(file.fileName)}`;
    const up = await this.db.storage.from('evidence').upload(path, file.bytes, { contentType: file.mediaType, upsert: false });
    if (up.error) throw new Error(`storage: ${up.error.message}`);
    const row = must(await this.db.from('evidence_items').insert({ id, owner_id: this.uid, incident_id: incidentId, file_name: safeFileName(file.fileName), storage_path: path, media_type: file.mediaType, file_size: file.bytes.length, sha256: file.sha256 || (await sha256Hex(file.bytes)) }).select('*').single());
    const item = toEvidence(row as Row);
    await this.addEvent(incidentId, 'evidence_added', { evidenceId: id, fileName: item.fileName, sha256: item.sha256, mediaType: item.mediaType });
    return item;
  }
  async listEvidence(incidentId?: string) {
    let q = this.db.from('evidence_items').select('*').is('deleted_at', null).order('created_at', { ascending: false });
    if (incidentId) q = q.eq('incident_id', incidentId);
    return (must(await q) as Row[]).map(toEvidence);
  }
  async evidenceUsageBytes() {
    return (await this.listEvidence()).reduce((a, e) => a + e.fileSize, 0);
  }
  async deleteEvidence(id: string) {
    const r = must(await this.db.from('evidence_items').select('*').eq('id', id).is('deleted_at', null).maybeSingle());
    if (!r) return null;
    const item = toEvidence(r as Row);
    await this.db.storage.from('evidence').remove([item.storagePath]);
    must(await this.db.from('evidence_items').update({ deleted_at: new Date().toISOString() }).eq('id', id));
    await this.addEvent(item.incidentId, 'evidence_deleted', { evidenceId: id, fileName: item.fileName });
    return { ...item, deletedAt: new Date().toISOString() };
  }
  async createEvidenceUrl(id: string) {
    const r = must(await this.db.from('evidence_items').select('storage_path').eq('id', id).is('deleted_at', null).maybeSingle());
    if (!r) return null;
    const s = await this.db.storage.from('evidence').createSignedUrl((r as Row).storage_path as string, 60);
    return s.error ? null : s.data.signedUrl;
  }

  async saveCaseworker(state: CaseworkerState, completed: boolean) {
    must(await this.db.from('caseworker_sessions').upsert({ id: state.sessionId, owner_id: this.uid, scenario: state.scenario, answers: state.answers, incident_id: state.incidentId ?? null, initial_check_id: state.initialCheckId ?? null, completed_at: completed ? new Date().toISOString() : null }));
  }
  async getCaseworker(id: string) {
    const r = must(await this.db.from('caseworker_sessions').select('*').eq('id', id).maybeSingle()) as Row | null;
    if (!r) return null;
    return { sessionId: r.id as string, scenario: r.scenario as CaseworkerState['scenario'], answers: r.answers as CaseworkerState['answers'], incidentId: (r.incident_id as string) ?? null, initialCheckId: (r.initial_check_id as string) ?? null, createdAt: r.created_at as string, updatedAt: r.updated_at as string };
  }

  async saveTrustGraph(checkId: string, graph: TrustGraph) {
    const assessment = (await this.db.from('assessments').select('id').eq('check_id', checkId).maybeSingle()).data as Row | null;
    const ids = new Map<string, string>();
    for (const e of graph.entities) {
      const hash = await sha256Hex(new TextEncoder().encode(`${e.type}:${e.value}`));
      const existing = (await this.db.from('entities').select('id').eq('owner_id', this.uid).eq('entity_type', e.type).eq('value_sha256', hash).maybeSingle()).data as Row | null;
      if (existing) {
        ids.set(e.key, existing.id as string);
        await this.db.from('entities').update({ last_seen: new Date().toISOString() }).eq('id', existing.id as string);
      } else {
        const r = await this.db.from('entities').insert({ owner_id: this.uid, entity_type: e.type, canonical_value: e.value.slice(0, 512), value_sha256: hash, display_label: e.label.slice(0, 200), attributes: { checkId } }).select('id').single();
        if (!r.error && r.data) ids.set(e.key, (r.data as Row).id as string);
      }
    }
    const rows = graph.edges
      .filter((x) => ids.has(x.subject) && ids.has(x.object))
      .map((x) => ({ owner_id: this.uid, subject_id: ids.get(x.subject), predicate: x.predicate, object_id: ids.get(x.object), source_id: x.provenance, evidence_refs: x.evidenceIds, assessment_id: assessment?.id ?? null, observed_at: x.observedAt, valid_until: x.validUntil, confidence: x.confidence, verification: x.verification === 'verified' ? 'observed' : x.verification, assertion: x.assertion === 'fact' ? 'observation' : x.assertion, attributes: { checkId, note: x.note ?? null } }));
    if (rows.length) await this.db.from('entity_relationships').insert(rows);
  }
  async getTrustGraph(checkId: string): Promise<TrustGraph | null> {
    const rels = (await this.db.from('entity_relationships').select('*, s:subject_id(entity_type, canonical_value, display_label), o:object_id(entity_type, canonical_value, display_label)').contains('attributes', { checkId })).data as Row[] | null;
    if (!rels?.length) return null;
    const entities = new Map<string, TrustGraph['entities'][number]>();
    const keyOf = (e: Row) => `${e.entity_type}:${e.canonical_value}`;
    for (const r of rels) for (const side of [r.s as Row, r.o as Row]) entities.set(keyOf(side), { key: keyOf(side), type: side.entity_type as never, value: side.canonical_value as string, label: side.display_label as string });
    return {
      entities: [...entities.values()],
      edges: rels.map((r) => ({ key: r.id as string, subject: keyOf(r.s as Row), predicate: r.predicate as never, object: keyOf(r.o as Row), provenance: r.source_id as string, evidenceIds: r.evidence_refs as string[], observedAt: r.observed_at as string, validUntil: (r.valid_until as string) ?? null, confidence: r.confidence as never, verification: r.verification as never, assertion: r.assertion as never, note: ((r.attributes as Row)?.note as string) ?? undefined })),
    };
  }
  async previewInvitation(token: string) {
    const r = await this.db.rpc('preview_family_invitation', { invite_token: token });
    const row = (r.data as Row[] | null)?.[0];
    if (r.error || !row) return null;
    return { groupName: row.group_name as string, inviteeLabel: row.invitee_label as string, role: row.role as string, scopes: row.scopes as FamilyScope[], expiresAt: row.expires_at as string };
  }

  async getFamily(): Promise<FamilyOverview> {
    const g = must(await this.db.from('family_groups').select('*').eq('owner_id', this.uid).maybeSingle()) as Row | null;
    let members: FamilyOverview['members'] = [];
    let invitations: FamilyOverview['invitations'] = [];
    if (g) {
      const sums = must(await this.db.rpc('family_member_summaries', { gid: g.id })) as Row[];
      members = sums.map((s) => ({ membershipId: s.membership_id as string, displayName: (s.display_name as string) || 'Family member', role: s.role as 'member', scopes: s.scopes as FamilyScope[], consentedAt: null, highRiskChecks30d: (s.high_risk_checks_30d as number) ?? null, lastHighRiskAt: (s.last_high_risk_at as string) ?? null, openIncidents: (s.open_incidents as number) ?? null }));
      invitations = (must(await this.db.from('family_invitations').select('*').eq('group_id', g.id).order('created_at', { ascending: false })) as Row[]).map((i) => ({ id: i.id as string, inviteeLabel: i.invitee_label as string, role: i.role as 'member', scopes: i.scopes as FamilyScope[], expiresAt: i.expires_at as string, createdAt: i.created_at as string, acceptedAt: (i.accepted_at as string) ?? null, revokedAt: (i.revoked_at as string) ?? null }));
    }
    const mine = must(await this.db.from('family_memberships').select('id, role, scopes, consented_at, revoked_at, family_groups(name)').eq('user_id', this.uid).neq('role', 'owner').is('revoked_at', null)) as Row[];
    return {
      ownedGroup: g ? { id: g.id as string, name: g.name as string, createdAt: g.created_at as string } : null,
      members,
      invitations,
      memberships: mine.map((m) => ({ membershipId: m.id as string, groupName: ((m.family_groups as Row | null)?.name as string) ?? 'Family group', ownerName: 'Group owner', role: m.role as string, scopes: m.scopes as FamilyScope[], consentedAt: (m.consented_at as string) ?? null })),
    };
  }
  async createFamilyGroup(name: string) {
    const existing = must(await this.db.from('family_groups').select('id, name').eq('owner_id', this.uid).maybeSingle()) as Row | null;
    if (existing) return { id: existing.id as string, name: existing.name as string };
    const r = must(await this.db.from('family_groups').insert({ owner_id: this.uid, name }).select('id, name').single()) as Row;
    return { id: r.id as string, name: r.name as string };
  }
  async createInvitation(input: { inviteeLabel: string; role: 'guardian' | 'member'; scopes: FamilyScope[] }) {
    const g = must(await this.db.from('family_groups').select('id').eq('owner_id', this.uid).maybeSingle()) as Row | null;
    if (!g) return null;
    const token = randomToken(24);
    const r = must(await this.db.from('family_invitations').insert({ group_id: g.id, invited_by: this.uid, invitee_label: input.inviteeLabel, role: input.role, scopes: input.scopes, token_hash: await sha256Hex(new TextEncoder().encode(token)) }).select('*').single()) as Row;
    return { token, invitation: { id: r.id as string, inviteeLabel: r.invitee_label as string, role: r.role as 'member', scopes: r.scopes as FamilyScope[], expiresAt: r.expires_at as string, createdAt: r.created_at as string, acceptedAt: null, revokedAt: null } };
  }
  async revokeInvitation(id: string) {
    const r = await this.db.from('family_invitations').update({ revoked_at: new Date().toISOString() }).eq('id', id).is('revoked_at', null).select('id');
    return !r.error && (r.data ?? []).length > 0;
  }
  async acceptInvitation(token: string) {
    const r = await this.db.rpc('accept_family_invitation', { invite_token: token });
    if (r.error) return null;
    return { membershipId: r.data as string };
  }
  async revokeMembership(membershipId: string) {
    const r = await this.db.from('family_memberships').update({ revoked_at: new Date().toISOString() }).eq('id', membershipId).neq('role', 'owner').is('revoked_at', null).select('id');
    return !r.error && (r.data ?? []).length > 0;
  }

  async audit(action: string, resourceType: string, resourceId: string | null, outcome: AuditView['outcome']) {
    await this.db.from('audit_events').insert({ actor_id: this.uid, action, resource_type: resourceType, resource_id: resourceId, outcome });
  }
  async listAudit(limit = 100) {
    return (must(await this.db.from('audit_events').select('*').order('created_at', { ascending: false }).limit(limit)) as Row[]).map((a) => ({ id: a.id as string, action: a.action as string, resourceType: a.resource_type as string, resourceId: (a.resource_id as string) ?? null, outcome: a.outcome as AuditView['outcome'], createdAt: a.created_at as string }));
  }

  async exportAll() {
    const incidents = await this.listIncidents();
    return {
      exportedAt: new Date().toISOString(),
      format: 'verity-export-v1',
      settings: await this.getSettings(),
      checks: await this.listChecks(10_000),
      incidents: await Promise.all(incidents.map(async (i) => ({ ...i, events: await this.listEvents(i.id), evidence: await this.listEvidence(i.id) }))),
      family: await this.getFamily(),
      consents: must(await this.db.from('user_consents').select('*')),
      audit: await this.listAudit(10_000),
      note: 'Evidence file contents are not included; download them individually from the Evidence Vault before deleting your account.',
    };
  }
  async deleteAccount() {
    if (!this.admin) throw new Error('account deletion requires SUPABASE_SERVICE_ROLE_KEY on the server');
    const files = await this.listEvidence();
    if (files.length) await this.db.storage.from('evidence').remove(files.map((f) => f.storagePath));
    const res = await this.admin.auth.admin.deleteUser(this.uid);
    if (res.error) throw new Error(`auth: ${res.error.message}`);
  }
}
