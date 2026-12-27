import type { FamilyScope } from '@verity/core';

/**
 * Authorisation helpers shared by the server repositories. These mirror the
 * Postgres RLS policies in supabase/migrations so demo mode enforces the same
 * boundaries as production.
 */
export interface Owned {
  ownerId: string;
}

export function isOwner(actorId: string | null | undefined, resource: Owned | null | undefined): boolean {
  return !!actorId && !!resource && resource.ownerId === actorId;
}

export interface MembershipLike {
  groupOwnerId: string;
  userId: string;
  role: 'owner' | 'guardian' | 'member';
  scopes: FamilyScope[];
  consentedAt: string | null;
  revokedAt: string | null;
}

/** A viewer may see a member's shared summary only with active, consented membership and the scope granted. */
export function canViewFamilyScope(viewerId: string, m: MembershipLike, scope: FamilyScope): boolean {
  if (!m.consentedAt || m.revokedAt) return false;
  if (viewerId === m.userId) return true;
  const viewerIsSteward = viewerId === m.groupOwnerId;
  return viewerIsSteward && m.scopes.includes(scope);
}

export function isAdmin(actorId: string | null | undefined, adminIds: string[]): boolean {
  return !!actorId && adminIds.includes(actorId);
}
