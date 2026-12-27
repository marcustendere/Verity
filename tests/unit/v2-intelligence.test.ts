import { describe, expect, it } from 'vitest';
import {
  assess, buildTrustGraph, clusterCampaigns, cosine, currentEdges, findSimilarInHistory, inspectUrlStatic, jaccard, lexicalVector,
  matchPatternLibrary, normaliseForMatch, PREDICATES, wordShingles, type PatternItem,
} from '@verity/core';
import { inspectUrlLive, RemoteUrlInspector } from '@verity/intelligence';
import { BENIGN_FIXTURES, SCAM_FIXTURES } from '../fixtures/messages';

const now = new Date('2026-12-27T12:00:00Z');

describe('pattern intelligence: fuzzy and lexical matching', () => {
  it('normalises numbers, amounts and links', () => {
    expect(normaliseForMatch('Pay £1.45 at https://x.example/a now 123')).toBe('pay amount at url now 0');
  });
  it('shingle Jaccard and lexical cosine detect near-duplicates', () => {
    const a = 'Your parcel is on hold due to an unpaid fee of £1.45, pay now';
    const b = 'Your parcel is on hold due to an unpaid fee of £2.99, pay today';
    expect(jaccard(wordShingles(a), wordShingles(b))).toBeGreaterThan(0.5);
    expect(cosine(lexicalVector(a), lexicalVector(b))).toBeGreaterThan(0.8);
    expect(cosine(lexicalVector(a), lexicalVector(BENIGN_FIXTURES.friend))).toBeLessThan(0.5);
  });
  it('matches the illustrative library for scam-like wording but not benign text', () => {
    expect(matchPatternLibrary(SCAM_FIXTURES.royalMailParcel).map((m) => m.patternId)).toContain('pat.parcel_fee');
    expect(matchPatternLibrary(BENIGN_FIXTURES.friend)).toEqual([]);
  });
  it('pattern matches add only weak, inference-labelled findings', () => {
    const a = assess('text', 'Hi mum this is my new number, I lost my phone. Can you help me with something today?', { now });
    const pf = a.findings.filter((f) => f.signalId.startsWith('pattern.'));
    expect(pf.length).toBeGreaterThan(0);
    for (const f of pf) {
      expect(f.strength).toBe('weak');
      expect(f.assertion).toBe('inference');
      expect(f.ruleVersion).toMatch(/^patterns@/);
    }
  });
  it("finds similar checks in the user's own history by indicator or wording", () => {
    const history: PatternItem[] = [
      { id: 'c1', text: 'Royal Mail fee unpaid pay at royalmail-fee.com', domains: ['royalmail-fee.com'], phones: [], emails: [], createdAt: '2026-12-20T10:00:00Z', risky: true },
      { id: 'c2', text: 'See you at football on Saturday', domains: [], phones: [], emails: [], createdAt: '2026-12-21T10:00:00Z', risky: false },
    ];
    const m = findSimilarInHistory({ text: 'Another text: pay the fee at royalmail-fee.com/now', domains: ['royalmail-fee.com'], phones: [], emails: [] }, history);
    expect(m[0]).toMatchObject({ patternId: 'c1', method: 'shared_indicator', source: 'own_history' });
  });
  it('clusters candidates with a shared indicator, suppresses weak clusters and never attributes', () => {
    const items: PatternItem[] = [
      { id: 'a', text: 'Pay your toll now at toll-pay.top', domains: ['toll-pay.top'], phones: [], emails: [], createdAt: '2026-12-01T00:00:00Z', risky: true },
      { id: 'b', text: 'Different wording entirely, unpaid charge toll-pay.top', domains: ['toll-pay.top'], phones: [], emails: [], createdAt: '2026-12-03T00:00:00Z', risky: true },
      { id: 'c', text: 'Your tax refund is ready claim at refund-hmrc.xyz', domains: ['refund-hmrc.xyz'], phones: [], emails: [], createdAt: '2026-12-04T00:00:00Z', risky: true },
      { id: 'd', text: 'Pay your toll now at toll-pay.top', domains: ['toll-pay.top'], phones: [], emails: [], createdAt: '2026-12-05T00:00:00Z', risky: false },
    ];
    const clusters = clusterCampaigns(items);
    expect(clusters).toHaveLength(1);
    expect(clusters[0]!.memberIds.sort()).toEqual(['a', 'b']);
    expect(clusters[0]!.status).toBe('candidate');
    expect(clusters[0]!.reason).toMatch(/does not identify who is behind it/);
  });
});

describe('Trust Graph', () => {
  it('records claims as claims and inferences as inferences, with provenance and evidence', () => {
    const a = assess('text', SCAM_FIXTURES.royalMailParcel, { now });
    const g = buildTrustGraph(a);
    const claim = g.edges.find((e) => e.predicate === 'CLAIMS_TO_REPRESENT')!;
    expect(claim.assertion).toBe('claim');
    expect(claim.verification).toBe('unverified');
    const imp = g.edges.find((e) => e.predicate === 'IMPERSONATES')!;
    expect(imp.assertion).toBe('inference');
    expect(imp.evidenceIds.length).toBeGreaterThan(0);
    expect(imp.validUntil).not.toBeNull();
    expect(g.edges.some((e) => e.predicate === 'CONTAINS' && e.object.startsWith('url:'))).toBe(true);
    for (const e of g.edges) {
      expect(PREDICATES).toContain(e.predicate);
      expect(e.provenance).toBeTruthy();
      expect(e.observedAt).toBeTruthy();
    }
  });
  it('temporal filter drops expired relationships', () => {
    const g = buildTrustGraph(assess('text', SCAM_FIXTURES.royalMailParcel, { now }));
    const later = currentEdges(g.edges, new Date('2027-06-01T00:00:00Z'));
    expect(later.length).toBeLessThan(g.edges.length);
    expect(later.some((e) => e.predicate === 'IMPERSONATES')).toBe(false);
  });
  it('contradicting evidence is linked with CONTRADICTED_BY', () => {
    const a = assess('text', 'Your Royal Mail parcel fee is unpaid. Pay now at https://www.royalmail.com/pay or royalmail-fee-pay.com', { now });
    expect(buildTrustGraph(a).edges.some((e) => e.predicate === 'CONTRADICTED_BY')).toBe(true);
  });
});

describe('Website Inspector', () => {
  it('static analysis breaks down the address without fetching', () => {
    const r = inspectUrlStatic('https://login.paypal.com.secure-check.top:8443/verify?redirect=https://evil.example/x#a');
    expect(r.components.registrableDomain).toBe('secure-check.top');
    expect(r.components.port).toBe('8443');
    expect(r.components.hasFragment).toBe(true);
    expect(r.embeddedRedirect).toBe('evil.example');
    expect(r.signals.map((s) => s.id)).toEqual(expect.arrayContaining(['url.brand_in_domain', 'url.embedded_redirect', 'url.nonstandard_port']));
  });
  it('flags executable downloads as malware risk', () => {
    const a = assess('url', 'https://parcel-tracker.example.net/app/track.apk', { now });
    expect(a.findings.find((f) => f.signalId === 'url.executable_download')!.category).toBe('malware');
    expect(a.verdict).toBe('high_risk');
  });
  it('live inspector follows redirects with per-hop SSRF checks and blocks private targets', async () => {
    const fetchImpl = (async (url: string, init: RequestInit) => {
      expect(init.credentials).toBe('omit');
      if (url.startsWith('https://short.example')) return new Response(null, { status: 301, headers: { location: 'https://landing.example/login' } });
      if (url.startsWith('https://landing.example')) return new Response('<html>', { status: 200, headers: { 'content-type': 'text/html' } });
      return new Response(null, { status: 301, headers: { location: 'http://169.254.169.254/latest/meta-data' } });
    }) as unknown as typeof fetch;
    const resolve = async (h: string) => (h === '169.254.169.254' ? ['169.254.169.254'] : ['93.184.216.34']);
    const ok = await inspectUrlLive('https://short.example/x', { resolve, fetchImpl });
    expect(ok.status).toBe('completed');
    expect(ok.redirectChain).toHaveLength(2);
    expect(ok.finalUrl).toBe('hxxps://landing[.]example/login');
    const blocked = await inspectUrlLive('https://bounce.example/', { resolve, fetchImpl });
    expect(blocked.status).toBe('blocked');
    const rebind = await inspectUrlLive('https://rebind.example/', { resolve: async () => ['127.0.0.1'], fetchImpl });
    expect(rebind.status).toBe('blocked');
  });
  it('remote inspector adapter degrades to a failed state when the worker is down', async () => {
    const fetchImpl = (async () => new Response('nope', { status: 500 })) as unknown as typeof fetch;
    const r = await new RemoteUrlInspector('https://inspector.example/inspect', 'secret-secret-secret', async () => ['93.184.216.34'], fetchImpl).inspect('https://x.example');
    expect(r.status).toBe('failed');
  });
});
