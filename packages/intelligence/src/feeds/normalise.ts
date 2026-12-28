import { analyseUrl } from '@verity/core';
import { canonicalHost, canonicalUrl, hashDomain, hashEmail, hashPhone, sha256Hex } from './hash';
import type { Assertion, Confidence, FeedCategory, FeedObservation, FeedSourceInfo } from './types';

interface Common {
  verdict: FeedObservation['verdict'];
  confidence: Confidence;
  assertion: Assertion;
  category: FeedCategory;
  observedAt: string;
  retrievedAt: string;
  expiresAt: string;
  metadata?: FeedObservation['metadata'];
  brandId?: string | null;
}

/** Hosts where a listing of one URL must never taint the whole host. */
const SHARED_HOSTS = /(^|\.)(google\.com|docs\.google\.com|forms\.gle|sites\.google\.com|github\.io|githubusercontent\.com|blogspot\.com|wordpress\.com|weebly\.com|wixsite\.com|webflow\.io|vercel\.app|netlify\.app|pages\.dev|workers\.dev|firebaseapp\.com|web\.app|herokuapp\.com|azurewebsites\.net|windows\.net|amazonaws\.com|cloudfront\.net|r2\.dev|ipfs\.io|dropbox\.com|onedrive\.live\.com|sharepoint\.com|t\.me|bit\.ly|tinyurl\.com)$/i;

function brandFor(url: string): string | null {
  const a = analyseUrl(url);
  return a.signals.find((s) => s.brandId && s.id !== 'url.official_domain')?.brandId ?? null;
}

export function urlObservation(info: FeedSourceInfo, rawUrl: string, c: Common): FeedObservation | null {
  const canonical = canonicalUrl(rawUrl);
  if (!canonical) return null;
  const host = canonicalHost(new URL(canonical).hostname);
  return {
    sourceId: info.id,
    indicatorType: 'url',
    indicatorHash: sha256Hex(`url:${canonical}`),
    canonical,
    domainHash: SHARED_HOSTS.test(host) ? undefined : hashDomain(host),
    brandId: c.brandId ?? brandFor(canonical),
    verdict: c.verdict, confidence: c.confidence, assertion: c.assertion, category: c.category,
    observedAt: c.observedAt, retrievedAt: c.retrievedAt, expiresAt: c.expiresAt,
    metadata: { ...(c.metadata ?? {}), sharedHost: SHARED_HOSTS.test(host) },
  };
}

export function domainObservation(info: FeedSourceInfo, host: string, c: Common): FeedObservation | null {
  const h = canonicalHost(host);
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(h) && !/^xn--/.test(h)) return null;
  if (SHARED_HOSTS.test(h) && !/\./.test(h.replace(SHARED_HOSTS, ''))) return null;
  return {
    sourceId: info.id, indicatorType: 'domain', indicatorHash: hashDomain(h), canonical: h,
    brandId: c.brandId ?? brandFor(`https://${h}/`),
    verdict: c.verdict, confidence: c.confidence, assertion: c.assertion, category: c.category,
    observedAt: c.observedAt, retrievedAt: c.retrievedAt, expiresAt: c.expiresAt, metadata: c.metadata ?? {},
  };
}

export function emailObservation(info: FeedSourceInfo, email: string, c: Common): FeedObservation | null {
  const e = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(e)) return null;
  return { sourceId: info.id, indicatorType: 'email', indicatorHash: hashEmail(e), canonical: e, brandId: c.brandId ?? null, verdict: c.verdict, confidence: c.confidence, assertion: c.assertion, category: c.category, observedAt: c.observedAt, retrievedAt: c.retrievedAt, expiresAt: c.expiresAt, metadata: c.metadata ?? {} };
}

export function phoneObservation(info: FeedSourceInfo, phone: string, c: Common): FeedObservation | null {
  const digits = phone.replace(/[^\d+]/g, '');
  if (digits.replace(/\D/g, '').length < 9) return null;
  return { sourceId: info.id, indicatorType: 'phone', indicatorHash: hashPhone(digits), canonical: digits, brandId: c.brandId ?? null, verdict: c.verdict, confidence: c.confidence, assertion: c.assertion, category: c.category, observedAt: c.observedAt, retrievedAt: c.retrievedAt, expiresAt: c.expiresAt, metadata: c.metadata ?? {} };
}

/** Deduplicates by (source, type, hash), keeping the most recent observation. */
export function dedupe(obs: FeedObservation[]): FeedObservation[] {
  const m = new Map<string, FeedObservation>();
  for (const o of obs) {
    const k = `${o.sourceId}|${o.indicatorType}|${o.indicatorHash}`;
    const prev = m.get(k);
    if (!prev || prev.observedAt < o.observedAt) m.set(k, o);
  }
  return [...m.values()];
}
