import { describe, expect, it } from 'vitest';
import { assess } from '@verity/core';
import { FeedCacheProvider, hashDomain, hashUrl, IndicatorIndex, runAssessmentStaged, type ReputationProvider, type StoredObservation } from '@verity/intelligence';
import type { ProviderObservation } from '@verity/core';

const NOW = new Date('2026-12-28T01:00:00.000Z');

/** Builds a realistic index: 100k hashed listings (synthetic, reserved domains). */
function bigIndex(n = 100_000) {
  const obs: StoredObservation[] = [];
  for (let i = 0; i < n; i++) {
    const host = `phish-${i}.example`;
    obs.push({ sourceId: 'src.feed.phishstats', indicatorType: 'url', indicatorHash: hashUrl(`https://${host}/login`)!, domainHash: hashDomain(host), verdict: 'malicious', confidence: 'medium', assertion: 'allegation', category: 'phishing', brandId: null, observedAt: NOW.toISOString(), retrievedAt: NOW.toISOString(), expiresAt: '2027-01-10T00:00:00.000Z', metadata: {} });
  }
  return new IndicatorIndex(obs, NOW);
}

const p95 = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length * 0.95)]!;

class SlowRemote implements ReputationProvider {
  readonly name = 'Slow remote';
  readonly isDemo = false;
  constructor(private ms: number) {}
  async lookup(ind: { urls: string[] }): Promise<ProviderObservation[]> {
    await new Promise((r) => setTimeout(r, this.ms));
    return ind.urls.map((u) => ({ provider: this.name, indicator: u, indicatorType: 'url', verdict: 'malicious', retrievedAt: NOW.toISOString() }));
  }
}

describe('latency budget (scan path)', () => {
  const index = bigIndex();
  const provider = new FeedCacheProvider(() => index, () => NOW);
  const samples = [
    'Royal Mail: Your parcel is on hold due to an unpaid fee of £1.45. Pay within 24 hours: https://phish-4242.example/login',
    'HMRC: You are due a tax refund of £326.40. Claim now at https://hmrc-refund-claim.example/verify before it expires.',
    'Hi Mum, I dropped my phone, this is my new number. Can you send £250 to my friend for rent? I\'ll pay you back tomorrow.',
    'https://secure-barclays-login.example/account/update?id=1',
  ];

  it('deterministic engine + O(1) feed-cache lookup: p95 under 50 ms', async () => {
    const times: number[] = [];
    for (let i = 0; i < 200; i++) {
      const content = samples[i % samples.length]!;
      const t0 = performance.now();
      const staged = await runAssessmentStaged('text', content, { providers: [provider], now: NOW });
      times.push(performance.now() - t0);
      expect(staged.pending).toEqual([]);
    }
    const lookups: number[] = [];
    for (let i = 0; i < 2000; i++) {
      const t0 = performance.now();
      index.lookup({ urls: [`https://phish-${i}.example/login`], domains: [`phish-${i}.example`] }, NOW);
      lookups.push(performance.now() - t0);
    }
    const result = { scanP50: [...times].sort((a, b) => a - b)[100]!, scanP95: p95(times), lookupP95: p95(lookups), indexSize: index.size };
    console.info(`[latency] engine+cache p50=${result.scanP50.toFixed(2)}ms p95=${result.scanP95.toFixed(2)}ms; index lookup p95=${(result.lookupP95 * 1000).toFixed(1)}µs over ${result.indexSize} indicators`);
    expect(result.scanP95).toBeLessThan(50);
    expect(result.lookupP95).toBeLessThan(1);
  });

  it('feed-cache match is applied inline (no network) and names the source', async () => {
    const staged = await runAssessmentStaged('text', samples[0]!, { providers: [provider], now: NOW });
    expect(staged.first.findings.some((f) => f.sourceIds.includes('src.feed.phishstats'))).toBe(true);
  });

  it('a slow remote provider never blocks: provisional result within the budget, enriched result later', async () => {
    const t0 = performance.now();
    const staged = await runAssessmentStaged('url', 'https://unlisted-7.example/login', { providers: [provider, new SlowRemote(400)], now: NOW, budgetMs: 60 });
    const firstMs = performance.now() - t0;
    expect(firstMs).toBeLessThan(150);
    expect(staged.first.status).toBe('provisional');
    expect(staged.pending).toEqual(['Slow remote']);
    expect(staged.first.limitations[0]).toMatch(/^Still checking: Slow remote/);
    const final = await staged.final;
    expect(final.assessmentId).toBe(staged.first.assessmentId);
    expect(final.status).toBe('completed');
    expect(final.findings.some((f) => f.title.includes('Slow remote'))).toBe(true);
    console.info(`[latency] provisional result in ${firstMs.toFixed(1)}ms with a 400ms remote provider pending`);
  });

  it('a fast remote provider is folded into the first response', async () => {
    const staged = await runAssessmentStaged('url', 'https://x.example/', { providers: [new SlowRemote(5)], now: NOW, budgetMs: 200 });
    expect(staged.pending).toEqual([]);
    expect(staged.first.status).toBe('completed');
  });

  it('engine alone stays fast', () => {
    const times: number[] = [];
    for (let i = 0; i < 300; i++) { const t0 = performance.now(); assess('text', samples[i % 4]!, { now: NOW }); times.push(performance.now() - t0); }
    console.info(`[latency] engine only p95=${p95(times).toFixed(2)}ms`);
    expect(p95(times)).toBeLessThan(50);
  });
});
