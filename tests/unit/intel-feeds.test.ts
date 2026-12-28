import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  adapterGate, canonicalUrl, extractWarnedDetails, FcaWarningsAdapter, FEED_SOURCES, feedFetch, FeedCacheProvider, GovUkAdvisoryAdapter, hashUrl, IndicatorIndex,
  MemoryIntelStore, NcscAdvisoryAdapter, parseFeed, PhishStatsAdapter, PhishTankAdapter, runPipeline, ThreatFoxAdapter, toStored, UrlhausAdapter, type AdapterContext,
} from '@verity/intelligence';
import { assess } from '@verity/core';

const fx = (f: string) => readFileSync(join(__dirname, '../fixtures/intel', f), 'utf8');
const NOW = new Date('2026-12-28T01:00:00.000Z');

/** Fake fetch serving recorded fixtures; records requests; never touches the network. */
function fakeFetch(routes: Record<string, { status?: number; body?: string; headers?: Record<string, string> } | ((req: Request) => Response)>) {
  const calls: { url: string; headers: Record<string, string>; method: string }[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
    calls.push({ url, headers, method: init?.method ?? 'GET' });
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    if (!key) return new Response('not found', { status: 404 });
    const r = routes[key]!;
    if (typeof r === 'function') return r(new Request(url, init));
    return new Response(r.status === 304 ? null : r.body ?? '', { status: r.status ?? 200, headers: r.headers });
  }) as typeof fetch;
  return { f, calls };
}
const ctx = (f: typeof fetch, env: Record<string, string> = {}, state?: AdapterContext['state']): AdapterContext => ({ env, now: () => NOW, fetchImpl: f, state });

describe('hashing and canonicalisation', () => {
  it('canonicalises URLs so trivial variants hash the same', () => {
    expect(canonicalUrl('HTTPS://WWW.Example.COM:443/a/?q=1#frag')).toBe('https://example.com/a?q=1');
    expect(hashUrl('hxxps://example[.]com/a/')).toBe(hashUrl('https://example.com/a'));
    expect(canonicalUrl('javascript:alert(1)')).toBeNull();
  });
});

describe('source gating (licences)', () => {
  it('needs_key sources are skipped without their key', () => {
    expect(adapterGate(FEED_SOURCES.urlhaus, {}).allowed).toBe(false);
    expect(adapterGate(FEED_SOURCES.urlhaus, { ABUSECH_AUTH_KEY: 'k' }).allowed).toBe(true);
  });
  it('needs_agreement sources stay disabled until permission is recorded', () => {
    expect(adapterGate(FEED_SOURCES.fcaWarnings, {}).allowed).toBe(false);
    expect(adapterGate(FEED_SOURCES.fcaWarnings, { FCA_REUSE_PERMISSION: 'yes' }).allowed).toBe(false);
    expect(adapterGate(FEED_SOURCES.fcaWarnings, { FCA_REUSE_PERMISSION: 'granted' }).allowed).toBe(true);
  });
  it('every source records licence, attribution, redistribution and review date', () => {
    for (const s of Object.values(FEED_SOURCES)) {
      expect(s.licence.length, s.id).toBeGreaterThan(10);
      expect(s.attribution.length, s.id).toBeGreaterThan(3);
      expect(s.termsUrl, s.id).toMatch(/^https:\/\//);
      expect(s.termsReviewedOn, s.id).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });
});

describe('feedFetch', () => {
  it('sends If-None-Match / If-Modified-Since and handles 304', async () => {
    const { f, calls } = fakeFetch({ 'https://feed.test/': { status: 304, headers: { etag: '"v2"' } } });
    const r = await feedFetch({ url: 'https://feed.test/x', allowedHosts: ['feed.test'], state: { etag: '"v1"', lastModified: 'Sun, 27 Dec 2026 12:00:00 GMT' }, fetchImpl: f });
    expect(r.notModified).toBe(true);
    expect(calls[0]!.headers['if-none-match']).toBe('"v1"');
    expect(calls[0]!.headers['if-modified-since']).toBe('Sun, 27 Dec 2026 12:00:00 GMT');
  });
  it('retries 5xx with backoff then succeeds', async () => {
    let n = 0;
    const { f } = fakeFetch({ 'https://feed.test/': () => (++n < 3 ? new Response('down', { status: 503 }) : new Response('ok', { status: 200, headers: { etag: '"e"' } })) });
    const r = await feedFetch({ url: 'https://feed.test/', allowedHosts: ['feed.test'], fetchImpl: f, retries: 2, sleep: async () => {} });
    expect(r.body).toBe('ok');
    expect(r.attempts).toBe(3);
    expect(r.state.etag).toBe('"e"');
  });
  it('does not retry 4xx and refuses redirects to other hosts', async () => {
    const { f, calls } = fakeFetch({ 'https://feed.test/forbidden': { status: 403 }, 'https://feed.test/redir': { status: 302, headers: { location: 'https://evil.test/' } } });
    await expect(feedFetch({ url: 'https://feed.test/forbidden', allowedHosts: ['feed.test'], fetchImpl: f, sleep: async () => {} })).rejects.toThrow(/403/);
    expect(calls).toHaveLength(1);
    await expect(feedFetch({ url: 'https://feed.test/redir', allowedHosts: ['feed.test'], fetchImpl: f, retries: 0 })).rejects.toThrow(/host not allowed/);
  });
  it('times out', async () => {
    const slow = (async (_u: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_, rej) => init?.signal?.addEventListener('abort', () => rej(new Error('aborted'))))) as typeof fetch;
    await expect(feedFetch({ url: 'https://feed.test/', allowedHosts: ['feed.test'], fetchImpl: slow, timeoutMs: 20, retries: 0 })).rejects.toThrow();
  });
});

describe('PhishStats adapter', () => {
  it('normalises, dedupes and labels listings as allegations', async () => {
    const { f, calls } = fakeFetch({ 'https://api.phishstats.info/': { body: fx('phishstats.json') } });
    const r = await new PhishStatsAdapter().run(ctx(f));
    expect(r.status).toBe('ok');
    expect(r.rawCount).toBe(5);
    expect(r.observations).toHaveLength(3); // duplicate URL merged, invalid URL dropped
    const rm = r.observations.find((o) => o.canonical.includes('royalmail'))!;
    expect(rm).toMatchObject({ sourceId: 'src.feed.phishstats', verdict: 'malicious', confidence: 'medium', assertion: 'allegation', category: 'phishing', brandId: 'royalmail' });
    expect(rm.indicatorHash).toMatch(/^[0-9a-f]{64}$/);
    expect(rm.expiresAt > NOW.toISOString()).toBe(true);
    const weebly = r.observations.find((o) => o.canonical.includes('weebly'))!;
    expect(weebly.domainHash).toBeUndefined(); // shared host is never tainted
    expect(calls[0]!.url).toContain('_size=100');
  });
  it('respects its minimum polling interval', async () => {
    const { f, calls } = fakeFetch({});
    const r = await new PhishStatsAdapter().run(ctx(f, {}, { lastFetchedAt: new Date(NOW.getTime() - 30 * 60_000).toISOString() }));
    expect(r.status).toBe('skipped');
    expect(calls).toHaveLength(0);
  });
});

describe('key-gated adapters', () => {
  it('URLhaus parses the recent CSV export with the Auth-Key in the path', async () => {
    const { f, calls } = fakeFetch({ 'https://urlhaus-api.abuse.ch/': { body: fx('urlhaus-recent.csv'), headers: { etag: '"u1"' } } });
    expect((await new UrlhausAdapter().run(ctx(f))).status).toBe('skipped');
    const r = await new UrlhausAdapter().run(ctx(f, { ABUSECH_AUTH_KEY: 'test-key' }));
    expect(r.status).toBe('ok');
    expect(r.observations).toHaveLength(2);
    expect(r.observations[0]).toMatchObject({ category: 'malware', assertion: 'verified', verdict: 'malicious' });
    expect(r.observations.find((o) => o.metadata.urlStatus === 'online')!.confidence).toBe('high');
    expect(calls[0]!.url).toBe('https://urlhaus-api.abuse.ch/v2/files/exports/test-key/recent.csv');
    expect(r.state?.etag).toBe('"u1"');
  });
  it('ThreatFox keeps URL and domain IOCs only and sends the Auth-Key header', async () => {
    const { f, calls } = fakeFetch({ 'https://threatfox-api.abuse.ch/': { body: fx('threatfox.json') } });
    const r = await new ThreatFoxAdapter().run(ctx(f, { ABUSECH_AUTH_KEY: 'k' }));
    expect(r.observations.map((o) => o.indicatorType).sort()).toEqual(['domain', 'url']);
    expect(calls[0]!.headers['auth-key']).toBe('k');
    expect(calls[0]!.method).toBe('POST');
  });
  it('PhishTank keeps verified entries only', async () => {
    const { f } = fakeFetch({ 'https://data.phishtank.com/': { body: fx('phishtank.json') } });
    const r = await new PhishTankAdapter().run(ctx(f, { PHISHTANK_APP_KEY: 'app' }));
    expect(r.observations).toHaveLength(1);
    expect(r.observations[0]).toMatchObject({ assertion: 'verified', confidence: 'high', brandId: 'paypal' });
  });
  it('a 304 is reported as not_modified with no records', async () => {
    const { f } = fakeFetch({ 'https://urlhaus-api.abuse.ch/': { status: 304 } });
    const r = await new UrlhausAdapter().run(ctx(f, { ABUSECH_AUTH_KEY: 'k' }, { etag: '"u1"' }));
    expect(r.status).toBe('not_modified');
  });
});

describe('FCA warnings parser', () => {
  it('extracts only the warned firm and never the genuine firm a clone impersonates', async () => {
    const { f } = fakeFetch({ 'https://www.fca.org.uk/': { body: fx('fca-warnings.xml') } });
    const disabled = await new FcaWarningsAdapter().run(ctx(f));
    expect(disabled.status).toBe('skipped');
    expect(disabled.reason).toMatch(/written permission/);
    const r = await new FcaWarningsAdapter().run(ctx(f, { FCA_REUSE_PERMISSION: 'granted' }));
    const values = r.observations.map((o) => o.canonical);
    expect(values).toEqual(expect.arrayContaining(['examplecapital.example', 'support@examplecapital.example', '+442079460001', 'clone-firm.example', 'support@clone-firm.example']));
    expect(values.join(' ')).not.toMatch(/genuine/);
    expect(values).not.toContain('+442079460002');
    expect(r.observations[0]!.observedAt).toBe('2026-12-24T10:00:00.000Z');
  });
  it('extractWarnedDetails splits multiple values', () => {
    const d = extractWarnedDetails('X (updated)', 'Unauthorised firm details Name: X Email: a@x.example,b@x.example Website: https://x.example/ , www.y.example Telephone: 447441949763, 447441903139 What this means for you');
    expect(d.emails).toEqual(['a@x.example', 'b@x.example']);
    expect(d.websites).toEqual(['x.example', 'y.example']);
    expect(d.phones).toHaveLength(2);
  });
});

describe('advisory adapters (GOV.UK, NCSC)', () => {
  it('keeps consumer-scam items, writes VERITY summaries and never copies source prose', async () => {
    const { f } = fakeFetch({ 'https://www.gov.uk/': { body: fx('govuk.atom') }, 'https://www.ncsc.gov.uk/': { body: fx('ncsc.xml') } });
    const g = await new GovUkAdvisoryAdapter().run(ctx(f));
    expect(g.advisories).toHaveLength(1); // food fraud filtered out; both GOV.UK feeds dedupe to one item
    const a = g.advisories[0]!;
    expect(a).toMatchObject({ title: 'Nearly 2,000 Self Assessment scams reported', link: 'https://www.gov.uk/government/news/self-assessment-scams', publishedAt: '2026-11-17T10:30:00.000Z' });
    expect(a.tags.brands).toContain('hmrc');
    expect(a.tags.lures).toContain('tax_refund');
    expect(a.summary).not.toContain('ahead of the 31 January deadline');
    expect(a.summary).toMatch(/^GOV\.UK published an item about tax refund/);
    const n = await new NcscAdvisoryAdapter().run(ctx(f));
    expect(n.advisories.map((x) => x.title)).toEqual(['SIM swap fraud: how criminals use phone numbers to access your online accounts']);
  });
  it('parseFeed refuses entity declarations', () => {
    expect(() => parseFeed('<!DOCTYPE x [<!ENTITY a "b">]><rss><channel><item><title>&a;</title></item></channel></rss>')).toThrow(/entities/);
  });
});

describe('indicator index and feed cache provider (no network in the request path)', () => {
  it('O(1) exact URL, host and domain lookups; expired listings ignored', async () => {
    const { f } = fakeFetch({ 'https://api.phishstats.info/': { body: fx('phishstats.json') } });
    const r = await new PhishStatsAdapter().run(ctx(f));
    const stored = r.observations.map(toStored);
    stored.push({ ...stored[0]!, indicatorHash: 'f'.repeat(64), expiresAt: '2026-01-01T00:00:00.000Z' });
    const index = new IndicatorIndex(stored, NOW);
    expect(index.size).toBe(3);
    expect(index.lookup({ urls: ['https://royalmail-redelivery.example/pay'] }, NOW)[0]!.level).toBe('exact');
    expect(index.lookup({ domains: ['royalmail-redelivery.example'] }, NOW)[0]!.level).toBe('host');
    expect(index.lookup({ domains: ['site-123.weebly.com'] }, NOW)).toHaveLength(0);
    const noNet = (() => { throw new Error('network used'); }) as unknown as typeof fetch;
    void noNet;
    const provider = new FeedCacheProvider(() => index, () => NOW);
    const obs = await provider.lookup({ urls: ['https://royalmail-redelivery.example/pay'], domains: ['royalmail-redelivery.example'] });
    expect(obs.find((o) => o.indicatorType === 'url')).toMatchObject({ verdict: 'malicious', assertion: 'allegation', sourceId: 'src.feed.phishstats' });
    expect(obs.find((o) => o.indicatorType === 'domain')).toMatchObject({ verdict: 'suspicious' });
  });
  it('allegations from feeds strengthen a result but never make it a confirmed threat by themselves', async () => {
    const index = new IndicatorIndex((await new PhishStatsAdapter().run(ctx(fakeFetch({ 'https://api.phishstats.info/': { body: fx('phishstats.json') } }).f))).observations.map(toStored), NOW);
    const observations = await new FeedCacheProvider(() => index, () => NOW).lookup({ urls: ['https://royalmail-redelivery.example/pay'], domains: [] });
    const a = assess('url', 'https://royalmail-redelivery.example/pay', { now: NOW, observations, providersConfigured: ['VERITY feed cache'] });
    expect(a.verdict).not.toBe('confirmed_threat');
    expect(a.findings.some((x) => x.sourceIds.includes('src.feed.phishstats') && x.assertion === 'allegation')).toBe(true);
  });
});

describe('pipeline with memory store', () => {
  it('ingest upserts, records runs, keeps ETag state, and expire drops past-TTL rows', async () => {
    const { f } = fakeFetch({ 'https://api.phishstats.info/': { body: fx('phishstats.json'), headers: { etag: '"p1"' } }, 'https://www.gov.uk/': { body: fx('govuk.atom') }, 'https://www.ncsc.gov.uk/': { body: fx('ncsc.xml') } });
    const store = new MemoryIntelStore();
    const lines: string[] = [];
    const results = await runPipeline({ store, env: {}, now: () => NOW, fetchImpl: f, adapters: [new PhishStatsAdapter(), new GovUkAdvisoryAdapter(), new NcscAdvisoryAdapter(), new UrlhausAdapter()], log: (l) => lines.push(l) }, ['ingest', 'enrich', 'cluster', 'scenario_rank', 'expire']);
    expect(results.every((r) => r.outcome === 'success')).toBe(true);
    const snap = await store.load();
    expect(snap.observations).toHaveLength(3);
    expect(snap.observations.every((o) => !('canonical' in o))).toBe(true); // raw URLs never persisted
    // GOV.UK item (published 17 Nov, 30-day TTL) was expired by the expire job; NCSC item (8 Dec) remains.
    expect(snap.advisories.map((a) => a.sourceId)).toEqual(['src.feed.ncsc']);
    expect(snap.state['src.feed.phishstats']!.etag).toBe('"p1"');
    expect(snap.runs.map((r) => r.sourceId).sort()).toEqual(['src.feed.govuk-news', 'src.feed.ncsc', 'src.feed.phishstats']); // skipped URLhaus not recorded as a run
    expect(snap.jobs.map((j) => j.job)).toEqual(['ingest', 'enrich', 'cluster', 'scenario_rank', 'expire']);
    expect(snap.scenarios.length).toBeGreaterThan(0);
    expect(lines.join('\n')).not.toMatch(/royalmail-redelivery\.example/); // logs carry counts only
    const later = new Date(NOW.getTime() + 100 * 3_600_000);
    expect((await store.expire(later)).observations).toBe(3);
  });
  it('dry run persists nothing', async () => {
    const { f } = fakeFetch({ 'https://api.phishstats.info/': { body: fx('phishstats.json') } });
    const store = new MemoryIntelStore();
    await runPipeline({ store, env: {}, now: () => NOW, fetchImpl: f, adapters: [new PhishStatsAdapter()], dryRun: true }, ['ingest']);
    const snap = await store.load();
    expect(snap.observations).toHaveLength(0);
    expect(snap.jobs).toHaveLength(0);
  });
});
