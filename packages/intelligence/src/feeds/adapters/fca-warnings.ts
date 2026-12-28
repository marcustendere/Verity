import { feedFetch } from '../http';
import { canonicalHost } from '../hash';
import { dedupe, domainObservation, emailObservation, phoneObservation } from '../normalise';
import { FEED_SOURCES } from '../sources';
import type { AdapterContext, AdapterResult, FeedAdapter, FeedObservation } from '../types';
import { parseFeed } from '../xml';
import { addHours, failed, gateOrSkip, skipped, tooSoon } from './util';

export interface FcaWarningDetails { name: string; clone: boolean; websites: string[]; emails: string[]; phones: string[] }

/**
 * Extracts ONLY the warned (unauthorised/clone) firm's details. Clone warnings
 * also print the genuine authorised firm's details after "FCA authorised firm
 * details"; those are cut off so a real firm is never listed as a scam.
 */
export function extractWarnedDetails(title: string, text: string): FcaWarningDetails {
  const start = text.search(/(unauthori[sz]ed|clone) (firm|individual) details/i);
  let section = start >= 0 ? text.slice(start) : text;
  const end = section.search(/FCA authori[sz]ed firm details|genuine, authori[sz]ed firm|Scammers may give|Some firms may give|What this means for you/i);
  if (end > 0) section = section.slice(0, end);
  const field = (label: string) => {
    const m = new RegExp(`${label}:\\s*([^]*?)(?=\\s(?:Name|Address|Email|Website|Telephone|Phone|Firm Reference Number):|$)`, 'i').exec(section);
    return m ? m[1]!.split(/\s*[,;]\s*|\s+\/\s+/).map((s) => s.trim()).filter(Boolean) : [];
  };
  const websites = field('Website').map((w) => w.replace(/^https?:\/\//i, '').split('/')[0]!.trim()).filter((w) => /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(w)).map(canonicalHost);
  const emails = field('Email').filter((e) => /@/.test(e));
  const phones = field('(?:Telephone|Phone)').filter((p) => p.replace(/\D/g, '').length >= 9);
  return { name: title.replace(/\s*\((new|updated)\)\s*$/i, '').trim(), clone: /clone/i.test(title) || /clone firm details/i.test(section), websites: [...new Set(websites)], emails: [...new Set(emails)], phones: [...new Set(phones)] };
}

/**
 * FCA warnings RSS. The FCA's website terms require written permission before
 * storing its content in a retrieval system or monitoring it automatically, so
 * this adapter is disabled unless FCA_REUSE_PERMISSION=granted. It can still
 * be run in verify-only mode by the operator to check the parser.
 */
export class FcaWarningsAdapter implements FeedAdapter {
  readonly info = FEED_SOURCES.fcaWarnings;
  constructor(private readonly opts: { verifyOnly?: boolean } = {}) {}
  async run(ctx: AdapterContext): Promise<AdapterResult> {
    if (!this.opts.verifyOnly) {
      const gate = gateOrSkip(this.info, ctx);
      if (gate) return gate;
      if (tooSoon(this.info, ctx)) return skipped(this.info, 'polled within the hour', ctx);
    }
    const started = Date.now();
    try {
      const res = await feedFetch({ url: 'https://www.fca.org.uk/news/warnings/rss.xml', allowedHosts: ['www.fca.org.uk'], state: ctx.state, fetchImpl: ctx.fetchImpl, timeoutMs: 20_000 });
      const now = ctx.now();
      if (res.notModified) return { sourceId: this.info.id, status: 'not_modified', observations: [], advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: 304, rawCount: 0 };
      const entries = parseFeed(res.body);
      const obs: FeedObservation[] = [];
      for (const e of entries) {
        const d = extractWarnedDetails(e.title, e.text);
        const common = {
          verdict: 'suspicious' as const, confidence: 'high' as const, assertion: 'verified' as const, category: 'unauthorised_firm' as const,
          observedAt: e.published ?? now.toISOString(), retrievedAt: now.toISOString(), expiresAt: addHours(now, this.info.ttlHours),
          metadata: { warningUrl: e.link, clone: d.clone },
        };
        for (const w of d.websites) { const o = domainObservation(this.info, w, common); if (o) obs.push(o); }
        for (const m of d.emails) { const o = emailObservation(this.info, m, common); if (o) obs.push(o); }
        for (const p of d.phones) { const o = phoneObservation(this.info, p, common); if (o) obs.push(o); }
      }
      return { sourceId: this.info.id, status: 'ok', observations: dedupe(obs), advisories: [], state: res.state, fetchedAt: now.toISOString(), durationMs: Date.now() - started, httpStatus: res.status, rawCount: entries.length };
    } catch (e) {
      return failed(this.info, e, ctx, started);
    }
  }
}
