import { analyseUrl, BRANDS, skeleton } from '@verity/core';
import { parse as parseDomain } from 'tldts';
import { domainObservation } from '../feeds/normalise';
import { FEED_SOURCES } from '../feeds/sources';
import type { FeedObservation } from '../feeds/types';
import type { CtEntry } from './ct-log';

/**
 * Certificate Transparency lookalike watcher ("early warning signal").
 *
 * A newly issued certificate for a domain that imitates a UK brand is a
 * PRE-CAMPAIGN signal: attackers often obtain TLS before sending lures. It is
 * NOT proof of a scam: brand owners, resellers and researchers register such
 * names too. Matches are stored as low-confidence inferences that expire,
 * and only become stronger when another source corroborates them.
 */
export interface WatchTerm { brandId: string; token: string }

/** UK watchlist: banks, HMRC, DVLA, Royal Mail, Evri, NHS, GOV.UK services, major retailers and utilities. */
export const UK_WATCHLIST: WatchTerm[] = [
  ...['hmrc', 'dvla', 'govuk', 'gov-uk', 'royalmail', 'royal-mail', 'evri', 'myhermes', 'nhs-', '-nhs', 'tvlicens', 'ofgem', 'barclays', 'hsbc', 'lloyds', 'natwest', 'halifax', 'santander', 'nationwide', 'monzo', 'starlingbank', 'revolut', 'paypal', 'octopusenergy', 'britishgas', 'yodel', 'parcelforce', 'dpd-', 'amazon', 'apple-id', 'appleid', 'icloud', 'netflix', 'vodafone', 'tesco', 'sainsburys', 'argos', 'johnlewis', 'asda', 'mands', 'marksandspencer', 'currys', 'ee-bill', 'o2-bill', 'bt-bill', 'ulez', 'dartcharge', 'congestion-charge'].map((token) => ({ token, brandId: brandForToken(token) })),
];

function brandForToken(token: string): string {
  const t = token.replace(/-/g, '');
  const b = BRANDS.find((x) => x.domainTokens.some((d) => skeleton(d) === skeleton(t)) || x.id === t);
  if (b) return b.id;
  const map: Record<string, string> = { nhs: 'nhs', govuk: 'govuk', parcelforce: 'royalmail', appleid: 'apple', icloud: 'apple', tesco: 'tesco', sainsburys: 'sainsburys', argos: 'argos', johnlewis: 'johnlewis', asda: 'asda', mands: 'marksandspencer', marksandspencer: 'marksandspencer', currys: 'currys', eebill: 'ee', o2bill: 'o2', btbill: 'bt', ulez: 'tfl', dartcharge: 'govuk', congestioncharge: 'tfl', dpd: 'dpd' };
  return map[t] ?? t;
}

/**
 * Registrable domains that legitimately contain watch tokens (brand-owned,
 * infrastructure, or common words). Reviewed list; additions need a source.
 */
export const CT_ALLOWLIST = new Set([
  'amazonaws.com', 'amazon.com', 'amazon.co.uk', 'amazontrust.com', 'amazonvideo.com', 'amazon.dev', 'aws.dev', 'a2z.com', 'amazonpay.com',
  'apple.com', 'icloud.com', 'icloud-content.com', 'paypal.com', 'paypal.me', 'paypalobjects.com', 'netflix.com', 'netflix.net', 'nflxvideo.net', 'nflxso.net',
  'hsbc.com', 'hsbc.co.uk', 'hsbcnet.com', 'hsbc.com.hk', 'barclays.com', 'barclays.co.uk', 'barclaycard.co.uk', 'lloydsbank.com', 'lloydsbank.co.uk', 'lloydsbankinggroup.com',
  'natwest.com', 'natwestgroup.com', 'halifax.co.uk', 'santander.co.uk', 'santander.com', 'nationwide.co.uk', 'monzo.com', 'starlingbank.com', 'revolut.com', 'revolut.me',
  'royalmail.com', 'royalmailgroup.com', 'evri.com', 'myhermes.co.uk', 'dpd.co.uk', 'dpd.com', 'yodel.co.uk', 'parcelforce.com', 'tvlicensing.co.uk', 'ofgem.gov.uk',
  'octopus.energy', 'octopusenergy.com', 'britishgas.co.uk', 'vodafone.co.uk', 'vodafone.com', 'tesco.com', 'tescobank.com', 'sainsburys.co.uk', 'argos.co.uk', 'johnlewis.com', 'asda.com', 'marksandspencer.com', 'currys.co.uk',
  'nhs.uk', 'nhs.net', 'gov.uk', 'lloydsbanking.com', 'sfdc.net', 'salesforce.com', 'nationwide.com', 'nationwideinsurance.com',
]);

/** Tokens that are also ordinary words or common business names: only flagged next to a lure word. */
const GENERIC_TOKENS = new Set(['amazon', 'nationwide', 'netflix', 'tesco', 'argos', 'asda', 'currys', 'vodafone', 'santander', 'halifax', 'evri', 'yodel', 'icloud', 'apple-id', 'appleid', 'monzo', 'revolut', 'paypal', 'lloyds', 'barclays', 'natwest', 'hsbc', 'octopusenergy', 'britishgas', 'johnlewis', 'mands', 'marksandspencer', 'sainsburys']);
const LURE_CONTEXT = /(log-?in|sign-?in|verif|secure|security|refund|rebate|claim|account|pay(ment)?|bill(ing)?|update|support|help|deliver|parcel|track|redeliver|fee|tax|uk-?|gov|alert|auth|wallet|unlock|confirm|reward|bonus|prize|gift|card|bank|online|service|portal|customer|resolution|dispute|fraud|protect|recovery|id-|-id)/i;

/** Developer/editorial contexts that make a brand token benign far more often than not. */
const BENIGN_CONTEXT = /(clone|tutorial|demo|portfolio|fan|review|news|blog|wiki|staging|stage|sandbox|-dev\b|\bdev-)/i;
const esc = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/**
 * Token must START a label or hyphen/digit-separated segment ("royalmail-fee",
 * "secure-hsbc"), so "languageofgems" never matches "ofgem" and "forticloud"
 * never matches "icloud". Short tokens (< 6 chars: nhs, dpd, dvla, evri) must
 * also END the segment, so "nhsfederation" or "dvlandscapes" do not match.
 */
export function tokenOnBoundary(hay: string, token: string): boolean {
  const t = token.replace(/^-|-$/g, '');
  const right = t.length < 6 ? '(?:[.\\-\\d]|$)' : '';
  return new RegExp(`(?:^|[.\\-\\d])${esc(t)}${right}`).test(hay);
}
/** Brand-owned top-level domains (.amazon, .apple, .hsbc ...) are controlled by the brand. */
const BRAND_TLDS = new Set(['amazon', 'apple', 'hsbc', 'barclays', 'barclaycard', 'natwest', 'lloyds', 'halifax', 'santander', 'nationwide', 'icloud', 'netflix', 'vodafone', 'tesco', 'bt', 'dhl', 'ups', 'paypal', 'nhs']);
const RANDOM_LABEL = /^(?=.*\d)[a-z0-9]{20,}$|^[a-z0-9-]{40,}$/;

export interface CtMatch { name: string; registrable: string; brandId: string; token: string; signals: string[]; issuedAt: string; ctIndex: number }

/** Matches CT names against the watchlist using VERITY's lookalike engine; brand-owned and allowlisted domains are excluded. */
export function matchCtEntries(entries: CtEntry[], watch: WatchTerm[] = UK_WATCHLIST): CtMatch[] {
  const seen = new Set<string>();
  const out: CtMatch[] = [];
  const tokens = watch.map((w) => ({ ...w, sk: skeleton(w.token) }));
  for (const e of entries) {
    for (const raw of e.names) {
      const name = raw.replace(/^\*\./, '');
      const p = parseDomain(name, { allowPrivateDomains: true });
      const reg = p.domain;
      if (!reg || CT_ALLOWLIST.has(reg)) continue;
      // Ignore government/NHS-controlled suffixes (gov.uk, nhs.uk are not registrable by the public).
      if (/\.(gov|nhs|police|mod|ac|sch)\.uk$|\.nhs\.(scot|wales)$|\.hscni\.net$/.test(name)) continue;
      if (BRAND_TLDS.has((p.publicSuffix ?? '').split('.').pop() ?? '')) continue;
      const label = p.domainWithoutSuffix ?? '';
      const sub = p.subdomain ?? '';
      const hay = `${sub}.${label}`.toLowerCase();
      const skHay = skeleton(hay);
      if (sub.split('.').some((l) => RANDOM_LABEL.test(l)) || sub.split('.').length > 3) continue;
      const hit = tokens.find((t) => (hay.includes(t.token.replace(/^-|-$/g, '')) && tokenOnBoundary(hay, t.token)) || (t.sk.length >= 6 && skHay.includes(t.sk) && !hay.includes(t.token)));
      if (!hit) continue;
      if (BENIGN_CONTEXT.test(hay)) continue;
      if (GENERIC_TOKENS.has(hit.token) && !LURE_CONTEXT.test(hay.replace(hit.token, ' '))) continue;
      const analysis = analyseUrl(`https://${name}/`);
      const brandSignals = analysis.signals.filter((s) => /lookalike|brand_|punycode/.test(s.id));
      // Require the lookalike engine to agree unless the token itself is brand-specific and in the registrable label.
      if (!brandSignals.length && !label.includes(hit.token.replace(/^-|-$/g, ''))) continue;
      // Exact brand label on another TLD (dpd.cz, amazon.de) is usually the brand's own country site: skip.
      if (brandSignals.length && brandSignals.every((x) => x.id === 'url.brand_wrong_suffix') && BRANDS.some((b) => b.officialDomains.some((d) => d.split('.')[0] === label))) continue;
      // Token only in a subdomain of someone else's domain: flag that host, never the whole registrable domain.
      const inLabel = tokenOnBoundary(label, hit.token) || brandSignals.some((x) => x.id !== 'url.brand_in_domain');
      const key = inLabel ? reg : name.replace(/^www\./, '');
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ name, registrable: key, brandId: brandSignals.find((s) => s.brandId)?.brandId ?? hit.brandId, token: hit.token, signals: [...new Set([...brandSignals.map((s) => s.id), ...analysis.signals.filter((s) => s.id === 'url.high_abuse_tld' || s.id === 'url.lure_path').map((s) => s.id)])], issuedAt: e.timestamp, ctIndex: e.index });
    }
  }
  return out;
}

/** Converts CT matches into low-confidence, expiring pre-campaign observations. */
export function ctMatchesToObservations(matches: CtMatch[], logName: string, now: Date): FeedObservation[] {
  const info = FEED_SOURCES.ctLog;
  const expires = new Date(now.getTime() + info.ttlHours * 3_600_000).toISOString();
  return matches.flatMap((m) => {
    const o = domainObservation(info, m.registrable, {
      verdict: 'suspicious', confidence: 'low', assertion: 'inference', category: 'lookalike_precampaign', brandId: m.brandId,
      observedAt: m.issuedAt, retrievedAt: now.toISOString(), expiresAt: expires,
      metadata: { ctLog: logName, ctIndex: m.ctIndex, token: m.token, signals: m.signals.join(','), label: 'early warning signal: newly certified lookalike domain, unverified' },
    });
    return o ? [o] : [];
  });
}
