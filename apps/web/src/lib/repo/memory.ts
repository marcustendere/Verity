import { DEFAULT_SETTINGS, type TrustGraph, type CaseworkerState, type CheckRecord, type EvidenceItem, type FamilyScope, type Incident, type IncidentEvent, type Settings } from '@verity/core';
import { randomToken, safeFileName, sha256Hex, signToken } from '@verity/security';
import type { AuditView, CreateIncidentInput, EventType, EvidenceUpload, FamilyInvitationView, FamilyOverview, NewCheck, Repository, UpdateIncidentInput } from './types';

/**
 * LOCAL / DEMO repository. In-process store (optionally persisted to a JSON
 * file in development) that enforces the same ownership rules as the
 * Postgres RLS policies. Not for production: data is per-instance.
 */
interface Invitation extends FamilyInvitationView {
  groupId: string;
  invitedBy: string;
  tokenHash: string;
  acceptedBy: string | null;
}
interface Membership {
  id: string;
  groupId: string;
  userId: string;
  role: 'owner' | 'guardian' | 'member';
  scopes: FamilyScope[];
  consentedAt: string | null;
  revokedAt: string | null;
}
export interface MemoryData {
  settings: Record<string, Settings>;
  checks: (CheckRecord & { expiresAt: string })[];
  incidents: Incident[];
  events: IncidentEvent[];
  evidence: EvidenceItem[];
  blobs: Record<string, string>; // storagePath -> base64
  caseworker: (CaseworkerState & { ownerId: string; completedAt: string | null })[];
  groups: { id: string; ownerId: string; name: string; createdAt: string }[];
  memberships: Membership[];
  invitations: Invitation[];
  consents: { id: string; userId: string; purpose: string; version: string; grantedAt: string; revokedAt: string | null }[];
  audit: (AuditView & { actorId: string | null })[];
  graphs: { checkId: string; ownerId: string; graph: TrustGraph }[];
}

export function emptyData(): MemoryData {
  return { settings: {}, checks: [], incidents: [], events: [], evidence: [], blobs: {}, caseworker: [], groups: [], memberships: [], invitations: [], consents: [], audit: [], graphs: [] };
}

export interface MemoryStore {
  data: MemoryData;
  save(): void;
}

export function createMemoryStore(initial?: MemoryData, onSave?: (d: MemoryData) => void): MemoryStore {
  const store: MemoryStore = { data: initial ?? emptyData(), save: () => onSave?.(store.data) };
  return store;
}

const uuid = () => globalThis.crypto.randomUUID();
const b64 = (bytes: Uint8Array) => {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};

export function readBlob(store: MemoryStore, storagePath: string): Uint8Array | null {
  const v = store.data.blobs[storagePath];
  return v ? Uint8Array.from(atob(v), (c) => c.charCodeAt(0)) : null;
}

export class MemoryRepository implements Repository {
  readonly kind = 'memory' as const;
  constructor(private store: MemoryStore, private uid: string, private signingSecret: string, private now: () => Date = () => new Date()) {}

  private get d() {
    return this.store.data;
  }
  private t() {
    return this.now().toISOString();
  }
  private ownIncident(id: string) {
    return this.d.incidents.find((i) => i.id === id && i.ownerId === this.uid) ?? null;
  }
  private purgeExpired() {
    const n = this.t();
    const before = this.d.checks.length;
    this.d.checks = this.d.checks.filter((c) => c.expiresAt > n);
    if (this.d.checks.length !== before) this.store.save();
  }

  async getSettings(): Promise<Settings> {
    return { ...DEFAULT_SETTINGS, ...(this.d.settings[this.uid] ?? {}) };
  }
  async updateSettings(patch: Partial<Settings>): Promise<Settings> {
    const next = { ...(await this.getSettings()), ...patch };
    this.d.settings[this.uid] = next;
    if (patch.storeChecks !== undefined) {
      this.d.consents.push({ id: uuid(), userId: this.uid, purpose: 'store_checks', version: 'v1', grantedAt: this.t(), revokedAt: patch.storeChecks ? null : this.t() });
    }
    this.store.save();
    return next;
  }

  async saveCheck(input: NewCheck): Promise<CheckRecord> {
    if (input.incidentId && !this.ownIncident(input.incidentId)) throw new Error('incident not found');
    const createdAt = this.t();
    const rec = {
      id: uuid(),
      ownerId: this.uid,
      incidentId: input.incidentId,
      inputType: input.inputType,
      redactedInput: input.redactedInput,
      verdict: input.verdict,
      status: input.status,
      confidence: input.confidence,
      severity: input.severity,
      explanation: input.explanation,
      createdAt,
      expiresAt: new Date(this.now().getTime() + input.retentionDays * 86_400_000).toISOString(),
    };
    this.d.checks.push(rec);
    this.store.save();
    const { expiresAt: _e, ...out } = rec;
    return out;
  }
  async listChecks(limit = 50) {
    this.purgeExpired();
    return this.d.checks.filter((c) => c.ownerId === this.uid).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, limit).map(({ expiresAt: _e, ...c }) => c);
  }
  async updateCheckAssessment(id: string, a: CheckRecord['explanation']) {
    const c = this.d.checks.find((x) => x.id === id && x.ownerId === this.uid);
    if (!c) return false;
    Object.assign(c, { verdict: a.verdict, status: a.status, confidence: a.confidence, severity: a.severity, explanation: a });
    this.store.save();
    return true;
  }
  async getCheck(id: string) {
    this.purgeExpired();
    const c = this.d.checks.find((x) => x.id === id && x.ownerId === this.uid);
    if (!c) return null;
    const { expiresAt: _e, ...out } = c;
    return out;
  }
  async deleteCheck(id: string) {
    const before = this.d.checks.length;
    this.d.checks = this.d.checks.filter((c) => !(c.id === id && c.ownerId === this.uid));
    this.d.graphs = this.d.graphs.filter((g) => !(g.checkId === id && g.ownerId === this.uid));
    this.store.save();
    return this.d.checks.length < before;
  }

  async createIncident(input: CreateIncidentInput): Promise<Incident> {
    const t = this.t();
    const inc: Incident = { id: uuid(), ownerId: this.uid, title: input.title, incidentType: input.incidentType, status: 'open', severity: input.severity ?? 'medium', summary: input.summary ?? '', createdAt: t, updatedAt: t };
    this.d.incidents.push(inc);
    this.d.events.push({ id: uuid(), incidentId: inc.id, actorId: this.uid, eventType: 'created', details: { title: inc.title }, createdAt: t });
    this.store.save();
    return inc;
  }
  async listIncidents() {
    return this.d.incidents.filter((i) => i.ownerId === this.uid).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }
  async getIncident(id: string) {
    return this.ownIncident(id);
  }
  async updateIncident(id: string, patch: UpdateIncidentInput) {
    const inc = this.ownIncident(id);
    if (!inc) return null;
    const from = inc.status;
    Object.assign(inc, Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)), { updatedAt: this.t() });
    if (patch.status && patch.status !== from) await this.addEvent(id, 'status_changed', { from, to: patch.status });
    else await this.addEvent(id, 'updated', { fields: Object.keys(patch) });
    this.store.save();
    return inc;
  }
  async deleteIncident(id: string) {
    const inc = this.ownIncident(id);
    if (!inc) return false;
    for (const e of this.d.evidence.filter((x) => x.incidentId === id)) delete this.d.blobs[e.storagePath];
    this.d.evidence = this.d.evidence.filter((x) => x.incidentId !== id);
    this.d.events = this.d.events.filter((x) => x.incidentId !== id);
    this.d.checks.forEach((c) => c.incidentId === id && (c.incidentId = null));
    this.d.incidents = this.d.incidents.filter((x) => x.id !== id);
    this.store.save();
    return true;
  }
  async addEvent(incidentId: string, eventType: EventType, details: Record<string, unknown>) {
    const inc = this.ownIncident(incidentId);
    if (!inc) return null;
    const ev: IncidentEvent = { id: uuid(), incidentId, actorId: this.uid, eventType, details, createdAt: this.t() };
    this.d.events.push(ev);
    inc.updatedAt = ev.createdAt;
    this.store.save();
    return ev;
  }
  async listEvents(incidentId: string) {
    if (!this.ownIncident(incidentId)) return [];
    return this.d.events.filter((e) => e.incidentId === incidentId).sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }
  async linkCheck(incidentId: string, checkId: string) {
    const inc = this.ownIncident(incidentId);
    const c = this.d.checks.find((x) => x.id === checkId && x.ownerId === this.uid);
    if (!inc || !c) return false;
    c.incidentId = incidentId;
    await this.addEvent(incidentId, 'check_linked', { checkId, verdict: c.verdict });
    return true;
  }
  async listChecksForIncident(incidentId: string) {
    if (!this.ownIncident(incidentId)) return [];
    return this.d.checks.filter((c) => c.incidentId === incidentId && c.ownerId === this.uid).map(({ expiresAt: _e, ...c }) => c);
  }

  async addEvidence(incidentId: string, file: EvidenceUpload) {
    if (!this.ownIncident(incidentId)) return null;
    const id = uuid();
    const storagePath = `${this.uid}/${incidentId}/${id}-${safeFileName(file.fileName)}`;
    const item: EvidenceItem = { id, ownerId: this.uid, incidentId, fileName: safeFileName(file.fileName), storagePath, mediaType: file.mediaType, fileSize: file.bytes.length, sha256: file.sha256 || (await sha256Hex(file.bytes)), createdAt: this.t(), deletedAt: null };
    this.d.blobs[storagePath] = b64(file.bytes);
    this.d.evidence.push(item);
    await this.addEvent(incidentId, 'evidence_added', { evidenceId: id, fileName: item.fileName, sha256: item.sha256, mediaType: item.mediaType });
    this.store.save();
    return item;
  }
  async listEvidence(incidentId?: string) {
    return this.d.evidence.filter((e) => e.ownerId === this.uid && !e.deletedAt && (!incidentId || e.incidentId === incidentId)).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
  async evidenceUsageBytes() {
    return (await this.listEvidence()).reduce((a, e) => a + e.fileSize, 0);
  }
  async deleteEvidence(id: string) {
    const e = this.d.evidence.find((x) => x.id === id && x.ownerId === this.uid && !x.deletedAt);
    if (!e) return null;
    e.deletedAt = this.t();
    delete this.d.blobs[e.storagePath];
    await this.addEvent(e.incidentId, 'evidence_deleted', { evidenceId: id, fileName: e.fileName });
    this.store.save();
    return e;
  }
  async createEvidenceUrl(id: string, origin: string) {
    const e = this.d.evidence.find((x) => x.id === id && x.ownerId === this.uid && !x.deletedAt);
    if (!e) return null;
    const token = await signToken({ eid: e.id, uid: this.uid }, this.signingSecret, 60);
    return `${origin}/api/evidence/download?token=${encodeURIComponent(token)}`;
  }

  async saveCaseworker(state: CaseworkerState, completed: boolean) {
    const existing = this.d.caseworker.find((c) => c.sessionId === state.sessionId);
    if (existing && existing.ownerId !== this.uid) throw new Error('forbidden');
    const row = { ...state, ownerId: this.uid, completedAt: completed ? this.t() : null };
    this.d.caseworker = this.d.caseworker.filter((c) => c.sessionId !== state.sessionId);
    this.d.caseworker.push(row);
    this.store.save();
  }
  async getCaseworker(id: string) {
    const c = this.d.caseworker.find((x) => x.sessionId === id && x.ownerId === this.uid);
    if (!c) return null;
    const { ownerId: _o, completedAt: _c, ...state } = c;
    return state;
  }

  async saveTrustGraph(checkId: string, graph: TrustGraph) {
    if (!this.d.checks.some((c) => c.id === checkId && c.ownerId === this.uid)) return;
    this.d.graphs = this.d.graphs.filter((g) => g.checkId !== checkId);
    this.d.graphs.push({ checkId, ownerId: this.uid, graph });
    this.store.save();
  }
  async getTrustGraph(checkId: string) {
    return this.d.graphs.find((g) => g.checkId === checkId && g.ownerId === this.uid)?.graph ?? null;
  }
  async previewInvitation(token: string) {
    const hash = await sha256Hex(new TextEncoder().encode(token));
    const inv = this.d.invitations.find((i) => i.tokenHash === hash && !i.revokedAt && !i.acceptedAt && i.expiresAt > this.t());
    if (!inv) return null;
    const g = this.d.groups.find((x) => x.id === inv.groupId);
    return { groupName: g?.name ?? 'Family group', inviteeLabel: inv.inviteeLabel, role: inv.role, scopes: inv.scopes, expiresAt: inv.expiresAt };
  }

  async getFamily(): Promise<FamilyOverview> {
    const owned = this.d.groups.find((g) => g.ownerId === this.uid) ?? null;
    const name = (uid: string) => this.d.settings[uid]?.displayName || 'Family member';
    const thirty = this.now().getTime() - 30 * 86_400_000;
    const members = owned
      ? this.d.memberships
          .filter((m) => m.groupId === owned.id && m.userId !== this.uid && m.consentedAt && !m.revokedAt)
          .map((m) => {
            const highRisk = this.d.checks.filter((c) => c.ownerId === m.userId && (c.verdict === 'high_risk' || c.verdict === 'confirmed_threat'));
            return {
              membershipId: m.id,
              displayName: name(m.userId),
              role: m.role,
              scopes: m.scopes,
              consentedAt: m.consentedAt,
              highRiskChecks30d: m.scopes.includes('high_risk_alerts') ? highRisk.filter((c) => new Date(c.createdAt).getTime() > thirty).length : null,
              lastHighRiskAt: m.scopes.includes('high_risk_alerts') ? (highRisk.map((c) => c.createdAt).sort().pop() ?? null) : null,
              openIncidents: m.scopes.includes('incident_status') ? this.d.incidents.filter((i) => i.ownerId === m.userId && i.status !== 'resolved').length : null,
            };
          })
      : [];
    const invitations = owned
      ? this.d.invitations.filter((i) => i.groupId === owned.id).map(({ groupId: _g, invitedBy: _b, tokenHash: _t, acceptedBy: _a, ...v }) => v)
      : [];
    const memberships = this.d.memberships
      .filter((m) => m.userId === this.uid && m.role !== 'owner' && !m.revokedAt)
      .map((m) => {
        const g = this.d.groups.find((x) => x.id === m.groupId)!;
        return { membershipId: m.id, groupName: g?.name ?? 'Family group', ownerName: name(g?.ownerId ?? ''), role: m.role, scopes: m.scopes, consentedAt: m.consentedAt };
      });
    return { ownedGroup: owned ? { id: owned.id, name: owned.name, createdAt: owned.createdAt } : null, members, invitations, memberships };
  }
  async createFamilyGroup(name: string) {
    const existing = this.d.groups.find((g) => g.ownerId === this.uid);
    if (existing) return { id: existing.id, name: existing.name };
    const g = { id: uuid(), ownerId: this.uid, name, createdAt: this.t() };
    this.d.groups.push(g);
    this.d.memberships.push({ id: uuid(), groupId: g.id, userId: this.uid, role: 'owner', scopes: [], consentedAt: g.createdAt, revokedAt: null });
    this.store.save();
    return { id: g.id, name: g.name };
  }
  async createInvitation(input: { inviteeLabel: string; role: 'guardian' | 'member'; scopes: FamilyScope[] }) {
    const g = this.d.groups.find((x) => x.ownerId === this.uid);
    if (!g) return null;
    const token = randomToken(24);
    const inv: Invitation = {
      id: uuid(), groupId: g.id, invitedBy: this.uid, inviteeLabel: input.inviteeLabel, role: input.role, scopes: [...new Set(input.scopes)],
      tokenHash: await sha256Hex(new TextEncoder().encode(token)), expiresAt: new Date(this.now().getTime() + 7 * 86_400_000).toISOString(),
      createdAt: this.t(), acceptedAt: null, acceptedBy: null, revokedAt: null,
    };
    this.d.invitations.push(inv);
    this.store.save();
    const { groupId: _g, invitedBy: _b, tokenHash: _t, acceptedBy: _a, ...view } = inv;
    return { invitation: view, token };
  }
  async revokeInvitation(id: string) {
    const g = this.d.groups.find((x) => x.ownerId === this.uid);
    const inv = this.d.invitations.find((i) => i.id === id && g && i.groupId === g.id);
    if (!inv || inv.revokedAt) return false;
    inv.revokedAt = this.t();
    this.store.save();
    return true;
  }
  async acceptInvitation(token: string) {
    const hash = await sha256Hex(new TextEncoder().encode(token));
    const inv = this.d.invitations.find((i) => i.tokenHash === hash);
    if (!inv || inv.revokedAt || inv.acceptedAt || inv.expiresAt < this.t() || inv.invitedBy === this.uid) return null;
    let m = this.d.memberships.find((x) => x.groupId === inv.groupId && x.userId === this.uid);
    if (m) Object.assign(m, { role: inv.role, scopes: inv.scopes, consentedAt: this.t(), revokedAt: null });
    else {
      m = { id: uuid(), groupId: inv.groupId, userId: this.uid, role: inv.role, scopes: inv.scopes, consentedAt: this.t(), revokedAt: null };
      this.d.memberships.push(m);
    }
    inv.acceptedAt = this.t();
    inv.acceptedBy = this.uid;
    this.d.consents.push({ id: uuid(), userId: this.uid, purpose: 'family_sharing', version: 'family-v1', grantedAt: this.t(), revokedAt: null });
    this.store.save();
    return { membershipId: m.id };
  }
  async revokeMembership(membershipId: string) {
    const m = this.d.memberships.find((x) => x.id === membershipId);
    if (!m || m.revokedAt || m.role === 'owner') return false;
    const g = this.d.groups.find((x) => x.id === m.groupId);
    if (m.userId !== this.uid && g?.ownerId !== this.uid) return false;
    m.revokedAt = this.t();
    if (m.userId === this.uid) {
      const c = this.d.consents.find((x) => x.userId === this.uid && x.purpose === 'family_sharing' && !x.revokedAt);
      if (c) c.revokedAt = this.t();
    }
    this.store.save();
    return true;
  }

  async audit(action: string, resourceType: string, resourceId: string | null, outcome: AuditView['outcome']) {
    this.d.audit.push({ id: uuid(), actorId: this.uid, action, resourceType, resourceId, outcome, createdAt: this.t() });
    if (this.d.audit.length > 20_000) this.d.audit.splice(0, 5_000);
    this.store.save();
  }
  async listAudit(limit = 100) {
    return this.d.audit.filter((a) => a.actorId === this.uid).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, limit).map(({ actorId: _a, ...v }) => v);
  }

  async exportAll() {
    const incidents = await this.listIncidents();
    return {
      exportedAt: this.t(),
      format: 'verity-export-v1',
      settings: await this.getSettings(),
      checks: await this.listChecks(10_000),
      trustGraphs: this.d.graphs.filter((g) => g.ownerId === this.uid),
      incidents: await Promise.all(incidents.map(async (i) => ({ ...i, events: await this.listEvents(i.id), evidence: await this.listEvidence(i.id) }))),
      family: await this.getFamily(),
      consents: this.d.consents.filter((c) => c.userId === this.uid),
      audit: await this.listAudit(10_000),
      note: 'Evidence file contents are not included; download them individually from the Evidence Vault before deleting your account.',
    };
  }
  async deleteAccount() {
    const uid = this.uid;
    for (const e of this.d.evidence.filter((x) => x.ownerId === uid)) delete this.d.blobs[e.storagePath];
    const myIncidents = new Set(this.d.incidents.filter((i) => i.ownerId === uid).map((i) => i.id));
    const myGroups = new Set(this.d.groups.filter((g) => g.ownerId === uid).map((g) => g.id));
    this.d.evidence = this.d.evidence.filter((x) => x.ownerId !== uid);
    this.d.events = this.d.events.filter((x) => !myIncidents.has(x.incidentId));
    this.d.incidents = this.d.incidents.filter((x) => x.ownerId !== uid);
    this.d.checks = this.d.checks.filter((x) => x.ownerId !== uid);
    this.d.graphs = this.d.graphs.filter((x) => x.ownerId !== uid);
    this.d.caseworker = this.d.caseworker.filter((x) => x.ownerId !== uid);
    this.d.invitations = this.d.invitations.filter((x) => !myGroups.has(x.groupId));
    this.d.memberships = this.d.memberships.filter((x) => x.userId !== uid && !myGroups.has(x.groupId));
    this.d.groups = this.d.groups.filter((x) => x.ownerId !== uid);
    this.d.consents = this.d.consents.filter((x) => x.userId !== uid);
    this.d.audit = this.d.audit.map((a) => (a.actorId === uid ? { ...a, actorId: null } : a));
    delete this.d.settings[uid];
    this.store.save();
  }
}

