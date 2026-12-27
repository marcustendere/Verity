export type AuditOutcome = 'success' | 'denied' | 'error';

export interface AuditEvent {
  id: string;
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  outcome: AuditOutcome;
  createdAt: string;
}

export function makeAuditEvent(e: Omit<AuditEvent, 'id' | 'createdAt'>, now = new Date()): AuditEvent {
  return { id: globalThis.crypto.randomUUID(), createdAt: now.toISOString(), ...e };
}

export function correlationId(): string {
  return globalThis.crypto.randomUUID();
}
