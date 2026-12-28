import { feedFetch } from '../http';
import { dedupe, domainObservation, urlObservation } from '../normalise';
import { FEED_SOURCES } from '../sources';
import type { AdapterContext, AdapterResult, FeedAdapter, FeedObservation } from '../types';
import { addHours, csvLine, failed, gateOrSkip, skipped, tooSoon } from './util';

const toIso = (s: string | undefined, fallback: Date) => {
  if (!s) return fallback.toISOString();
  const d = new Date(/Z|[+-]\d\d:?\d\d$/.test(s) ? s : `${s.replace(' ', 'T')}Z`);
  return Number.isNaN(d.getTime()) ? fallback.toISOString() : d.toISOString();
};

/** URLhaus "recent" CSV export (URLs added in the last 30 days). Needs a free abuse.ch Auth-Key. */
export class UrlhausAdapter implements FeedAdapter {
  readonly info = FEED_SOURCES.urlhaus;
  async run(ctx: AdapterContext): Promise<AdapterResult> {
    const gate = gateOrSkip(this.info, ctx);
    if (gate) return gate;
    if (tooSoon(this.info, ctx)) return skipped(this.info, 'polled within 15 minutes', ctx);
    const started = Date.now();
    try {
      const key = encodeURIComponent(ctx.env.ABUSECH_AUTH_KEY!);
      const res = await feedFetch({ url: `https://urlhaus-api.abuse.ch/v2/files/exports/${key}/recent.csv`, allowedHosts: ['urlhaus-api.abuse.ch'], state: ctx.state, fetchImpl: ctx.fetchImpl, timeoutMs: 60_000, maxBytes: 100 * 1024 * 1024 });
      const now = ctx.now();
      if (res.notModified) return { sourceId: this.info.id, status: 'not_modified', observations: [], advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: 304, rawCount: 0 };
      const lines = res.body.split(/\r?\n/).filter((l) => l && !l.startsWith('#'));
      const obs: FeedObservation[] = [];
      for (const line of lines.slice(0, ctx.maxRecords ?? 200_000)) {
        // id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
        const [id, dateadded, url, status, , threat, tags] = csvLine(line);
        if (!url || id === 'id') continue;
        const o = urlObservation(this.info, url, {
          verdict: 'malicious', confidence: status === 'online' ? 'high' : 'medium', assertion: 'verified', category: 'malware',
          observedAt: toIso(dateadded, now), retrievedAt: now.toISOString(), expiresAt: addHours(now, this.info.ttlHours),
          metadata: { sourceRecordId: id ?? null, urlStatus: status ?? null, threat: threat ?? null, tags: (tags ?? '').slice(0, 120) },
        });
        if (o) obs.push(o);
      }
      return { sourceId: this.info.id, status: 'ok', observations: dedupe(obs), advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: res.status, rawCount: lines.length };
    } catch (e) {
      return failed(this.info, e, ctx, started);
    }
  }
}

interface ThreatFoxIoc { id: string | number; ioc: string; ioc_type: string; threat_type?: string; malware_printable?: string; first_seen?: string; confidence_level?: number }

/** ThreatFox IOCs from the last day (query API). Needs a free abuse.ch Auth-Key. Only URL and domain IOCs are kept. */
export class ThreatFoxAdapter implements FeedAdapter {
  readonly info = FEED_SOURCES.threatfox;
  async run(ctx: AdapterContext): Promise<AdapterResult> {
    const gate = gateOrSkip(this.info, ctx);
    if (gate) return gate;
    if (tooSoon(this.info, ctx)) return skipped(this.info, 'polled within 15 minutes', ctx);
    const started = Date.now();
    try {
      const res = await feedFetch({ url: 'https://threatfox-api.abuse.ch/api/v1/', method: 'POST', body: JSON.stringify({ query: 'get_iocs', days: 1 }), headers: { 'auth-key': ctx.env.ABUSECH_AUTH_KEY!, 'content-type': 'application/json' }, allowedHosts: ['threatfox-api.abuse.ch'], fetchImpl: ctx.fetchImpl, timeoutMs: 45_000 });
      const now = ctx.now();
      const data = JSON.parse(res.body) as { query_status: string; data?: ThreatFoxIoc[] | string };
      if (data.query_status !== 'ok' || !Array.isArray(data.data)) {
        if (data.query_status === 'no_result') return { sourceId: this.info.id, status: 'ok', observations: [], advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: res.status, rawCount: 0 };
        throw new Error(`ThreatFox query_status=${data.query_status}`);
      }
      const obs: FeedObservation[] = [];
      for (const i of data.data.slice(0, ctx.maxRecords ?? 50_000)) {
        const common = {
          verdict: 'malicious' as const, confidence: (i.confidence_level ?? 0) >= 75 ? ('high' as const) : ('medium' as const), assertion: 'verified' as const, category: 'malware' as const,
          observedAt: toIso(i.first_seen?.replace(' UTC', ''), now), retrievedAt: now.toISOString(), expiresAt: addHours(now, this.info.ttlHours),
          metadata: { sourceRecordId: String(i.id), threatType: i.threat_type ?? null, malware: (i.malware_printable ?? '').slice(0, 60) },
        };
        const o = i.ioc_type === 'url' ? urlObservation(this.info, i.ioc, common) : i.ioc_type === 'domain' ? domainObservation(this.info, i.ioc, common) : null;
        if (o) obs.push(o);
      }
      return { sourceId: this.info.id, status: 'ok', observations: dedupe(obs), advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: res.status, rawCount: data.data.length };
    } catch (e) {
      return failed(this.info, e, ctx, started);
    }
  }
}
