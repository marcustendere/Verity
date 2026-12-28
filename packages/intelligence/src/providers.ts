import type { ProviderObservation } from '@verity/core';
import { safeFetch, type Resolver } from '@verity/security';

/**
 * Reputation provider adapters. Providers receive indicators extracted by
 * VERITY (never raw message bodies) and are queried server-side only.
 */
export interface IndicatorSet {
  urls: string[];
  domains: string[];
}

export interface ReputationProvider {
  readonly name: string;
  readonly isDemo: boolean;
  /** True for in-process providers (local hash index, demo list): no network, always in the fast path. */
  readonly local?: boolean;
  lookup(indicators: IndicatorSet, signal?: AbortSignal): Promise<ProviderObservation[]>;
}

/** TTL cache for provider results, keyed by provider + indicator. */
export class TtlCache<V> {
  private map = new Map<string, { value: V; expires: number }>();
  constructor(private ttlMs: number, private max = 5000, private now: () => number = () => Date.now()) {}
  get(key: string): V | undefined {
    const hit = this.map.get(key);
    if (!hit) return undefined;
    if (hit.expires < this.now()) {
      this.map.delete(key);
      return undefined;
    }
    return hit.value;
  }
  set(key: string, value: V) {
    if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value as string);
    this.map.set(key, { value, expires: this.now() + this.ttlMs });
  }
}

/**
 * DEMO provider: matches against reserved example domains only (RFC 2606
 * `.test`/`.example`/`.invalid` names and example.com). It never claims any
 * real-world domain is malicious. Enabled only in demo mode.
 */
export class DemoBlocklistProvider implements ReputationProvider {
  readonly name = 'VERITY demo blocklist';
  readonly isDemo = true;
  readonly local = true;
  private malicious = new Set(['phish.test', 'malware.test', 'royalmail-fee.test', 'bank-verify.example']);
  async lookup(ind: IndicatorSet): Promise<ProviderObservation[]> {
    const now = new Date().toISOString();
    return ind.domains
      .filter((d) => this.malicious.has(d))
      .map((d) => ({ provider: this.name, indicator: d, indicatorType: 'domain' as const, verdict: 'malicious' as const, retrievedAt: now, isDemo: true, detail: 'Listed in the VERITY demo dataset (reserved test domains only).' }));
  }
}

/**
 * Google Safe Browsing v4 Lookup API adapter. Only used when
 * URL_INTELLIGENCE_API_KEY is set. Review Google's terms (non-commercial use
 * restrictions apply to the Lookup API) before enabling in production.
 */
export class GoogleSafeBrowsingProvider implements ReputationProvider {
  readonly name = 'Google Safe Browsing';
  readonly isDemo = false;
  constructor(private apiKey: string, private resolve: Resolver, private fetchImpl?: typeof fetch) {}
  async lookup(ind: IndicatorSet): Promise<ProviderObservation[]> {
    const urls = ind.urls.slice(0, 50).map((u) => u.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.'));
    if (!urls.length) return [];
    const started = Date.now();
    const res = await safeFetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(this.apiKey)}`, {
      resolve: this.resolve,
      allowedHosts: ['safebrowsing.googleapis.com'],
      timeoutMs: 3500,
      maxRedirects: 0,
      fetchImpl: this.fetchImpl,
      init: {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'verity', clientVersion: '0.1.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: urls.map((url) => ({ url })),
          },
        }),
      },
    });
    if (res.status !== 200) throw new Error(`Safe Browsing returned ${res.status}`);
    const data = JSON.parse(res.body || '{}') as { matches?: { threat: { url: string }; threatType: string; cacheDuration?: string }[] };
    const now = new Date().toISOString();
    const matched = new Map((data.matches ?? []).map((m) => [m.threat.url, m]));
    return urls.map((u) => {
      const m = matched.get(u);
      return {
        provider: this.name,
        indicator: u,
        indicatorType: 'url' as const,
        verdict: m ? ('malicious' as const) : ('clean' as const),
        retrievedAt: now,
        responseMs: Date.now() - started,
        detail: m ? `Flagged as ${m.threatType.replace(/_/g, ' ').toLowerCase()}.` : undefined,
      };
    });
  }
}

/** Runs providers with a timeout each; failures become 'unavailable' observations instead of errors. */
export async function queryProviders(providers: ReputationProvider[], ind: IndicatorSet, cache?: TtlCache<ProviderObservation[]>, timeoutMs = 4000): Promise<ProviderObservation[]> {
  const results = await Promise.all(
    providers.map(async (p) => {
      const key = `${p.name}|${[...ind.urls, ...ind.domains].sort().join(',')}`;
      const cached = cache?.get(key);
      if (cached) return cached;
      try {
        const obs = await Promise.race([
          p.lookup(ind),
          new Promise<never>((_, rej) => setTimeout(() => rej(new Error('timeout')), timeoutMs)),
        ]);
        cache?.set(key, obs);
        return obs;
      } catch {
        return [{ provider: p.name, indicator: '*', indicatorType: 'url' as const, verdict: 'unavailable' as const, retrievedAt: new Date().toISOString(), isDemo: p.isDemo }];
      }
    }),
  );
  return results.flat();
}
