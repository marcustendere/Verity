import type { TrustGraph } from '@verity/core';
import type {
  CaseworkerState, CheckRecord, EvidenceItem, FamilyScope, Incident, IncidentEvent, Settings,
} from '@verity/core';
import type { z } from 'zod';
import type { CreateIncidentSchema, UpdateIncidentSchema } from '@verity/core';

export type NewCheck = Omit<CheckRecord, 'id' | 'ownerId' | 'createdAt'> & { retentionDays: number };
export type CreateIncidentInput = z.output<typeof CreateIncidentSchema>;
export type UpdateIncidentInput = z.output<typeof UpdateIncidentSchema>;
export type EventType = IncidentEvent['eventType'];

export interface FamilyMemberView {
  membershipId: string;
  displayName: string;
  role: 'owner' | 'guardian' | 'member';
  scopes: FamilyScope[];
  consentedAt: string | null;
  highRiskChecks30d: number | null;
  lastHighRiskAt: string | null;
  openIncidents: number | null;
}
export interface FamilyInvitationView {
  id: string;
  inviteeLabel: string;
  role: 'guardian' | 'member';
  scopes: FamilyScope[];
  expiresAt: string;
  createdAt: string;
  acceptedAt: string | null;
  revokedAt: string | null;
}
export interface FamilyOverview {
  ownedGroup: { id: string; name: string; createdAt: string } | null;
  members: FamilyMemberView[];
  invitations: FamilyInvitationView[];
  memberships: { membershipId: string; groupName: string; ownerName: string; role: string; scopes: FamilyScope[]; consentedAt: string | null }[];
}

export interface AuditView {
  id: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  outcome: 'success' | 'denied' | 'error';
  createdAt: string;
}

export interface EvidenceUpload {
  fileName: string;
  mediaType: string;
  bytes: Uint8Array;
  sha256: string;
}

/**
 * Data access boundary. Every method is scoped to the acting user and MUST
 * enforce ownership itself (memory) or via RLS (Supabase). Returning `null`
 * means "not found or not yours" — callers never learn which.
 */
export interface Repository {
  readonly kind: 'memory' | 'supabase';
  getSettings(): Promise<Settings>;
  updateSettings(patch: Partial<Settings>): Promise<Settings>;

  saveCheck(input: NewCheck): Promise<CheckRecord>;
  listChecks(limit?: number): Promise<CheckRecord[]>;
  getCheck(id: string): Promise<CheckRecord | null>;
  /** Replaces a stored check's assessment once asynchronous enrichment finishes (owner only). */
  updateCheckAssessment(id: string, assessment: CheckRecord['explanation']): Promise<boolean>;
  deleteCheck(id: string): Promise<boolean>;

  createIncident(input: CreateIncidentInput): Promise<Incident>;
  listIncidents(): Promise<Incident[]>;
  getIncident(id: string): Promise<Incident | null>;
  updateIncident(id: string, patch: UpdateIncidentInput): Promise<Incident | null>;
  deleteIncident(id: string): Promise<boolean>;
  addEvent(incidentId: string, eventType: EventType, details: Record<string, unknown>): Promise<IncidentEvent | null>;
  listEvents(incidentId: string): Promise<IncidentEvent[]>;
  linkCheck(incidentId: string, checkId: string): Promise<boolean>;
  listChecksForIncident(incidentId: string): Promise<CheckRecord[]>;

  addEvidence(incidentId: string, file: EvidenceUpload): Promise<EvidenceItem | null>;
  listEvidence(incidentId?: string): Promise<EvidenceItem[]>;
  evidenceUsageBytes(): Promise<number>;
  deleteEvidence(id: string): Promise<EvidenceItem | null>;
  createEvidenceUrl(id: string, origin: string): Promise<string | null>;

  saveCaseworker(state: CaseworkerState, completed: boolean): Promise<void>;
  getCaseworker(id: string): Promise<CaseworkerState | null>;

  saveTrustGraph(checkId: string, graph: TrustGraph): Promise<void>;
  getTrustGraph(checkId: string): Promise<TrustGraph | null>;

  previewInvitation(token: string): Promise<{ groupName: string; inviteeLabel: string; role: string; scopes: FamilyScope[]; expiresAt: string } | null>;
  getFamily(): Promise<FamilyOverview>;
  createFamilyGroup(name: string): Promise<{ id: string; name: string }>;
  createInvitation(input: { inviteeLabel: string; role: 'guardian' | 'member'; scopes: FamilyScope[] }): Promise<{ invitation: FamilyInvitationView; token: string } | null>;
  revokeInvitation(id: string): Promise<boolean>;
  acceptInvitation(token: string): Promise<{ membershipId: string } | null>;
  revokeMembership(membershipId: string): Promise<boolean>;

  audit(action: string, resourceType: string, resourceId: string | null, outcome: AuditView['outcome']): Promise<void>;
  listAudit(limit?: number): Promise<AuditView[]>;

  exportAll(): Promise<Record<string, unknown>>;
  deleteAccount(): Promise<void>;
}
