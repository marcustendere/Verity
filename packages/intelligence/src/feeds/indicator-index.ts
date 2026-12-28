import type { ProviderObservation } from '@verity/core';
import type { IndicatorSet, ReputationProvider } from '../providers';
import { canonicalHost, hashDomain, hashEmail, hashPhone, hashUrl, registrableDomain } from './hash';
import { FEED_SOURCES } from './sources';
import type { StoredObservation } from './store';

const SOURCE_NAMES: Record<string, string> = Object.fromEntries(Object.values(FEED_SOURCES).map((s) => [s.id, s.name]));

/**
 * In-memory hash index over ingested feed observations. Lookups are O(1)
 * Map gets per indicator (url, host, registrable domain, email, phone) and
 * NEVER touch the network, so the scan request path stays fast. The index is
 * rebuilt from the store by the refresh job / at server start.
 */
export class IndicatorIndex {
  private readonly byHash = new Map<string, StoredObservation[]>();
  private readonly byDomainHash = new Map<string, StoredObservation[]>();
  readonly size: number;
  readonly builtAt: string;
  constructor(observations: StoredObservation[], now: Date = new Date()) {
    const t = now.toISOString();
    let n = 0;
    for (const o of observations) {
      if (o.expiresAt <= t) continue;
      n++;
      push(this.byHash, o.indicatorHash, o);
      if (o.domainHash) push(this.byDomainHash, o.domainHash, o);
    }
    this.size = n;
    this.builtAt = t;
  }
  /** Exact matches for each indicator; URL listings also match their (non-shared) host. */
  lookup(ind: { urls?: string[]; domains?: string[]; emails?: string[]; phones?: string[] }, now: Date = new Date()): { indicator: string; type: StoredObservation['indicatorType']; match: StoredObservation; level: 'exact' | 'host' }[] {
    const t = now.toISOString();
    const out: { indicator: string; type: StoredObservation['indicatorType']; match: StoredObservation; level: 'exact' | 'host' }[] = [];
    const add = (indicator: string, type: StoredObservation['indicatorType'], list: StoredObservation[] | undefined, level: 'exact' | 'host') => {
      for (const m of list ?? []) if (m.expiresAt > t) out.push({ indicator, type, match: m, level });
    };
    for (const u of ind.urls ?? []) {
      const h = hashUrl(u);
      if (h) add(u, 'url', this.byHash.get(h), 'exact');
    }
    const hosts = new Set<string>();
    for (const d of ind.domains ?? []) {
      const host = canonicalHost(d);
      hosts.add(host);
      const reg = registrableDomain(host);
      if (reg) hosts.add(reg);
    }
    for (const host of hosts) {
      const dh = hashDomain(host);
      add(host, 'domain', this.byHash.get(dh), 'exact');
      add(host, 'domain', this.byDomainHash.get(dh), 'host');
    }
    for (const e of ind.emails ?? []) add(e, 'email', this.byHash.get(hashEmail(e)), 'exact');
    for (const p of ind.phones ?? []) add(p, 'phone', this.byHash.get(hashPhone(p)), 'exact');
    return out;
  }
}

function push<K, V>(m: Map<K, V[]>, k: K, v: V) {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
}

/**
 * ReputationProvider backed by the local IndicatorIndex. Zero network I/O.
 * Early-warning (CT lookalike) matches are passed as inferences; host-level
 * matches from URL feeds are downgraded to 'suspicious'.
 */
export class FeedCacheProvider implements ReputationProvider {
  readonly name = 'VERITY feed cache';
  readonly isDemo = false;
  readonly local = true;
  constructor(private readonly getIndex: () => IndicatorIndex | null, private readonly now: () => Date = () => new Date()) {}
  async lookup(ind: IndicatorSet & { emails?: string[]; phones?: string[] }): Promise<ProviderObservation[]> {
    const index = this.getIndex();
    if (!index) return [];
    const now = this.now();
    const seen = new Set<string>();
    const out: ProviderObservation[] = [];
    for (const r of index.lookup(ind, now)) {
      const key = `${r.match.sourceId}|${r.indicator}|${r.level}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const sourceName = SOURCE_NAMES[r.match.sourceId] ?? r.match.sourceId;
      const early = r.match.category === 'lookalike_precampaign';
      out.push({
        provider: sourceName,
        sourceId: r.match.sourceId,
        indicator: r.indicator,
        indicatorType: r.type,
        verdict: r.level === 'host' && r.match.verdict === 'malicious' ? 'suspicious' : r.match.verdict,
        retrievedAt: r.match.retrievedAt,
        expiresAt: r.match.expiresAt,
        assertion: early ? 'inference' : r.level === 'host' ? 'allegation' : r.match.assertion,
        detail: early
          ? 'Early warning signal: a certificate was recently issued for this look-alike domain (Certificate Transparency). Unverified — not proof of a scam on its own.'
          : r.match.category === 'unauthorised_firm'
            ? 'Listed on a regulator warning about unauthorised or clone firms.'
            : `${r.level === 'host' ? 'Another address on this host was' : 'Listed as'} ${r.match.category.replace(/_/g, ' ')} by ${sourceName} (listing observed ${r.match.observedAt.slice(0, 10)}).`,
      });
    }
    return out;
  }
}
