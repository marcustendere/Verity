import { feedFetch } from '../http';
import { dedupe, urlObservation } from '../normalise';
import { FEED_SOURCES } from '../sources';
import type { AdapterContext, AdapterResult, FeedAdapter, FeedObservation } from '../types';
import { addHours, failed, gateOrSkip, skipped, tooSoon } from './util';

interface PhishTankRow { phish_id: number | string; url: string; submission_time?: string; verification_time?: string; verified?: string; online?: string; target?: string }

/** PhishTank verified-online database (hourly). Requires a registered application key. */
export class PhishTankAdapter implements FeedAdapter {
  readonly info = FEED_SOURCES.phishtank;
  async run(ctx: AdapterContext): Promise<AdapterResult> {
    const gate = gateOrSkip(this.info, ctx);
    if (gate) return gate;
    if (tooSoon(this.info, ctx)) return skipped(this.info, 'polled within the last hour', ctx);
    const started = Date.now();
    try {
      const key = encodeURIComponent(ctx.env.PHISHTANK_APP_KEY!);
      const res = await feedFetch({
        url: `https://data.phishtank.com/data/${key}/online-valid.json`,
        allowedHosts: ['data.phishtank.com', 'cdn.phishtank.com'],
        state: ctx.state, headers: { 'user-agent': `phishtank/${ctx.env.PHISHTANK_USERNAME ?? 'verity'}` },
        fetchImpl: ctx.fetchImpl, timeoutMs: 60_000, maxBytes: 200 * 1024 * 1024,
      });
      const now = ctx.now();
      if (res.notModified) return { sourceId: this.info.id, status: 'not_modified', observations: [], advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: 304, rawCount: 0 };
      const rows = JSON.parse(res.body) as PhishTankRow[];
      const obs: FeedObservation[] = [];
      for (const r of rows.slice(0, ctx.maxRecords ?? 100_000)) {
        if (r.verified !== 'yes') continue;
        const o = urlObservation(this.info, r.url, {
          verdict: 'malicious', confidence: 'high', assertion: 'verified', category: 'phishing',
          observedAt: r.verification_time ? new Date(r.verification_time).toISOString() : now.toISOString(),
          retrievedAt: now.toISOString(), expiresAt: addHours(now, this.info.ttlHours),
          metadata: { sourceRecordId: String(r.phish_id), target: r.target && r.target !== 'Other' ? r.target.slice(0, 80) : null },
        });
        if (o) obs.push(o);
      }
      return { sourceId: this.info.id, status: 'ok', observations: dedupe(obs), advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: res.status, rawCount: rows.length };
    } catch (e) {
      return failed(this.info, e, ctx, started);
    }
  }
}
