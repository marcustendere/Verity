import { feedFetch } from '../http';
import { dedupe, urlObservation } from '../normalise';
import { FEED_SOURCES } from '../sources';
import type { AdapterContext, AdapterResult, FeedAdapter, FeedObservation } from '../types';
import { addHours, failed, gateOrSkip, skipped, tooSoon } from './util';

interface PhishStatsRow { id: number; url: string; date?: string; score?: number | string; host?: string; asn?: string | null; countrycode?: string | null; title?: string | null; domain_registered_n_days_ago?: number | null }

/**
 * PhishStats public API (anonymous tier: 50 requests/day/IP; data refresh ~90 min).
 * One request per run for the newest 100 records. Score is PhishStats' own 0–10
 * heuristic, so listings are allegations, never verified facts.
 */
export class PhishStatsAdapter implements FeedAdapter {
  readonly info = FEED_SOURCES.phishstats;
  constructor(private readonly pageSize = 100) {}
  async run(ctx: AdapterContext): Promise<AdapterResult> {
    const gate = gateOrSkip(this.info, ctx);
    if (gate) return gate;
    if (tooSoon(this.info, ctx)) return skipped(this.info, `polled less than ${this.info.minIntervalMinutes} min ago`, ctx);
    const started = Date.now();
    try {
      const headers: Record<string, string> = { accept: 'application/json' };
      if (ctx.env.PHISHSTATS_API_KEY) headers['x-api-key'] = ctx.env.PHISHSTATS_API_KEY;
      const res = await feedFetch({ url: `https://api.phishstats.info/api/phishing?_sort=-id&_size=${this.pageSize}`, allowedHosts: ['api.phishstats.info'], headers, fetchImpl: ctx.fetchImpl, timeoutMs: 20_000, retries: 1 });
      const now = ctx.now();
      const rows = JSON.parse(res.body || '[]') as PhishStatsRow[];
      if (!Array.isArray(rows)) throw new Error('unexpected PhishStats response shape');
      const obs: FeedObservation[] = [];
      for (const r of rows.slice(0, ctx.maxRecords ?? 5000)) {
        if (typeof r.url !== 'string') continue;
        const score = Number(r.score ?? 0);
        const o = urlObservation(this.info, r.url, {
          verdict: score >= 7 ? 'malicious' : 'suspicious',
          confidence: score >= 7 ? 'medium' : 'low',
          assertion: 'allegation',
          category: 'phishing',
          observedAt: r.date && !Number.isNaN(Date.parse(r.date)) ? new Date(r.date).toISOString() : now.toISOString(),
          retrievedAt: now.toISOString(),
          expiresAt: addHours(now, this.info.ttlHours),
          metadata: { sourceRecordId: r.id, score, asn: r.asn ?? null, country: r.countrycode ?? null, domainAgeDays: r.domain_registered_n_days_ago ?? null },
        });
        if (o) obs.push(o);
      }
      return { sourceId: this.info.id, status: 'ok', observations: dedupe(obs), advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: res.status, rawCount: rows.length };
    } catch (e) {
      return failed(this.info, e, ctx, started);
    }
  }
}
