import 'server-only';
import type { Assessment } from '@verity/core';

/**
 * Short-lived, owner-scoped holder for results of UNSAVED scans whose
 * enrichment finishes after the provisional response. Memory only, 2-minute
 * TTL, never persisted (the user chose not to save the check).
 */
const TTL = 2 * 60_000;
const MAX = 2000;
const map = new Map<string, { ownerId: string; assessment: Assessment | null; expires: number }>();

export function trackPending(id: string, ownerId: string, final: Promise<Assessment>) {
  if (map.size >= MAX) map.delete(map.keys().next().value as string);
  map.set(id, { ownerId, assessment: null, expires: Date.now() + TTL });
  final.then((a) => { const e = map.get(id); if (e) e.assessment = a; }).catch(() => map.delete(id));
}

export function getPending(id: string, ownerId: string): { done: boolean; assessment: Assessment | null } | null {
  const e = map.get(id);
  if (!e || e.ownerId !== ownerId) return null;
  if (e.expires < Date.now()) { map.delete(id); return null; }
  return { done: !!e.assessment, assessment: e.assessment };
}
