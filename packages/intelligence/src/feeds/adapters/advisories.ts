import { lureById, tagText } from '../../early-warning/ontology';
import { BRANDS } from '@verity/core';
import { sha256Hex } from '../hash';
import { feedFetch } from '../http';
import { FEED_SOURCES } from '../sources';
import type { AdapterContext, AdapterResult, AdvisoryItem, FeedAdapter, FeedSourceInfo } from '../types';
import { parseFeed } from '../xml';
import { addHours, failed, gateOrSkip, skipped, tooSoon } from './util';

/** Consumer-scam relevance: generic "fraud" news (internal fraud, smuggling, food fraud) is excluded. */
export const RELEVANT = /\b(scams?|scammers?|phishing|smishing|vishing|impersonat\w*|fake (texts?|emails?|websites?|calls?)|unauthori[sz]ed firms?|clone firms?|sim swap|account takeover|(fight|crackdown|action) against fraud|anti-fraud|fraud (targeting|against) (consumers|the public|people)|protect\w* .{0,40}from (fraud|scams))/i;

/**
 * Builds VERITY's own one-line summary from tags (never the source's prose).
 * The title and link are shown with attribution; readers follow the link for detail.
 */
export function advisorySummary(sourceName: string, tags: AdvisoryItem['tags']): string {
  const lures = tags.lures.map((l) => lureById(l)?.label.toLowerCase()).filter(Boolean);
  const brands = tags.brands.map((b) => BRANDS.find((x) => x.id === b)?.name).filter(Boolean);
  const what = lures.length ? `about ${lures.slice(0, 2).join(' and ')}` : 'about scams or fraud';
  const who = brands.length ? `, mentioning ${brands.slice(0, 3).join(', ')}` : '';
  const how = tags.channels.length ? ` (${tags.channels.slice(0, 2).join(', ')})` : '';
  return `${sourceName} published an item ${what}${who}${how}. Read the original for details.`;
}

abstract class RssAdvisoryAdapter implements FeedAdapter {
  abstract readonly info: FeedSourceInfo;
  protected abstract readonly urls: string[];
  protected abstract readonly host: string;
  protected abstract readonly shortName: string;
  async run(ctx: AdapterContext): Promise<AdapterResult> {
    const gate = gateOrSkip(this.info, ctx);
    if (gate) return gate;
    if (tooSoon(this.info, ctx)) return skipped(this.info, 'polled within the hour', ctx);
    const started = Date.now();
    try {
      const now = ctx.now();
      const items = new Map<string, AdvisoryItem>();
      let raw = 0;
      let state = ctx.state;
      let status = 200;
      for (const url of this.urls) {
        const res = await feedFetch({ url, allowedHosts: [this.host], state: this.urls.length === 1 ? ctx.state : undefined, fetchImpl: ctx.fetchImpl, timeoutMs: 20_000 });
        status = res.status;
        if (this.urls.length === 1) state = res.state;
        if (res.notModified) continue;
        const entries = parseFeed(res.body);
        raw += entries.length;
        for (const e of entries) {
          const hay = `${e.title} ${e.categories.join(' ')} ${e.text}`;
          if (!RELEVANT.test(hay)) continue;
          const tags = tagText(hay);
          const id = `${this.info.id}:${sha256Hex(e.link).slice(0, 16)}`;
          items.set(id, { id, sourceId: this.info.id, title: e.title.slice(0, 200), link: e.link, publishedAt: e.published, retrievedAt: now.toISOString(), expiresAt: addHours(e.published ? new Date(e.published) : now, this.info.ttlHours), summary: advisorySummary(this.shortName, tags), tags });
        }
      }
      if (status === 304 && !raw) return { sourceId: this.info.id, status: 'not_modified', observations: [], advisories: [], state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: 304, rawCount: 0 };
      return { sourceId: this.info.id, status: 'ok', observations: [], advisories: [...items.values()], state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: status, rawCount: raw };
    } catch (e) {
      return failed(this.info, e, ctx, started);
    }
  }
}

/** GOV.UK news & communications search feeds (OGL v3). */
export class GovUkAdvisoryAdapter extends RssAdvisoryAdapter {
  readonly info = FEED_SOURCES.govuk;
  protected readonly host = 'www.gov.uk';
  protected readonly shortName = 'GOV.UK';
  protected readonly urls = [
    'https://www.gov.uk/search/news-and-communications.atom?keywords=scam&order=updated-newest',
    'https://www.gov.uk/search/news-and-communications.atom?keywords=fraud&order=updated-newest',
  ];
}

/** NCSC news RSS (OGL v3), filtered to scam/phishing/fraud items. */
export class NcscAdvisoryAdapter extends RssAdvisoryAdapter {
  readonly info = FEED_SOURCES.ncsc;
  protected readonly host = 'www.ncsc.gov.uk';
  protected readonly shortName = 'The NCSC';
  protected readonly urls = ['https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml'];
}
