import type { FeedObservation } from '../feeds/types';

/**
 * Groups observations into campaign CANDIDATES for analyst review. A cluster
 * is never published or treated as confirmed automatically (v2 rule).
 */
export interface ClusterCandidate {
  id: string;
  label: string;
  reason: string;
  brandId: string | null;
  category: string;
  members: number;
  sources: string[];
  firstSeen: string;
  lastSeen: string;
  status: 'candidate';
  /** Indicator hashes only (no raw values). */
  memberHashes: string[];
}

export function clusterObservations(obs: FeedObservation[], opts: { minMembers?: number; windowHours?: number; now: Date }): ClusterCandidate[] {
  const min = opts.minMembers ?? 3;
  const since = opts.now.getTime() - (opts.windowHours ?? 72) * 3_600_000;
  const groups = new Map<string, { reason: string; brandId: string | null; category: string; list: FeedObservation[] }>();
  const add = (key: string, reason: string, o: FeedObservation) => {
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { reason, brandId: o.brandId ?? null, category: o.category, list: [] }));
    g.list.push(o);
  };
  for (const o of obs) {
    if (Date.parse(o.observedAt) < since) continue;
    if (o.brandId) add(`brand:${o.brandId}:${o.category}`, `same impersonated brand (${o.brandId}) and category within the window`, o);
    const asn = o.metadata.asn;
    if (typeof asn === 'string' && asn && o.brandId) add(`asn:${asn}:${o.brandId}`, `same brand hosted on the same network (${asn})`, o);
  }
  const out: ClusterCandidate[] = [];
  for (const [key, g] of groups) {
    const uniq = [...new Map(g.list.map((o) => [o.indicatorHash, o])).values()];
    if (uniq.length < min) continue;
    const times = uniq.map((o) => o.observedAt).sort();
    out.push({ id: `cl:${key}`, label: `${g.brandId ?? 'unbranded'} ${g.category.replace(/_/g, ' ')} cluster`, reason: g.reason, brandId: g.brandId, category: g.category, members: uniq.length, sources: [...new Set(uniq.map((o) => o.sourceId))].sort(), firstSeen: times[0]!, lastSeen: times[times.length - 1]!, status: 'candidate', memberHashes: uniq.map((o) => o.indicatorHash).slice(0, 200) });
  }
  return out.sort((a, b) => b.members - a.members);
}
