import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  activeMoments, blackFriday, clusterObservations, ctMatchesToObservations, detectTrends, generateScenarios, JevRanker, matchCtEntries, parseCheckpoint, parseDataTile,
  rankScenarios, readRecentEntries, eventsWithHistory, tilePath, tokenOnBoundary, type FeedObservation, type TrendEvent,
} from '@verity/intelligence';

const NOW = new Date('2026-12-28T01:00:00.000Z');
const tile = Buffer.from(readFileSync(join(__dirname, '../fixtures/intel/ct-tile.b64'), 'utf8').trim(), 'base64');

describe('Certificate Transparency reader', () => {
  it('computes static-ct-api tile paths', () => {
    expect(tilePath(0)).toBe('000');
    expect(tilePath(1234067)).toBe('x001/x234/067');
    expect(tilePath(8091500)).toBe('x008/x091/500');
  });
  it('parses checkpoints', () => {
    expect(parseCheckpoint('log.example/2027h1\n2071424226\nabc=\n')).toEqual({ origin: 'log.example/2027h1', size: 2071424226 });
    expect(() => parseCheckpoint('x\nnope')).toThrow();
  });
  it('parses x509 and precert TileLeaf entries and extracts SAN names', () => {
    const entries = parseDataTile(tile, 512);
    expect(entries).toHaveLength(3);
    expect(entries[0]).toMatchObject({ index: 512, timestamp: '2026-12-28T00:40:00.000Z' });
    expect(entries[0]!.names).toEqual(['royalmail-redelivery-fee.example', 'www.royalmail-redelivery-fee.example']);
    expect(entries[2]!.names).toContain('secure-hsbc-login.example');
  });
  it('reads the newest tiles through an injected fetch (no network)', async () => {
    const f = (async (u: RequestInfo | URL) => {
      const url = String(u);
      if (url.endsWith('/checkpoint')) return new Response('log.test/x\n1024\nsig\n');
      if (url.includes('/tile/data/')) return new Response(tile);
      return new Response('', { status: 404 });
    }) as typeof fetch;
    const r = await readRecentEntries({ log: { name: 'test', monitoringUrl: 'https://ct.test/', host: 'ct.test' }, tiles: 2, fetchImpl: f });
    expect(r.lastTile).toBe(3);
    expect(r.tilesRead).toBe(2);
    expect(r.entries).toHaveLength(6);
  });
});

describe('CT lookalike watcher', () => {
  it('token boundaries avoid substring false positives', () => {
    expect(tokenOnBoundary('languageofgems', 'ofgem')).toBe(false);
    expect(tokenOnBoundary('forticloud', 'icloud')).toBe(false);
    expect(tokenOnBoundary('nhsfederation', 'nhs-')).toBe(false);
    expect(tokenOnBoundary('dvlandscapes', 'dvla')).toBe(false);
    expect(tokenOnBoundary('royalmail-redelivery', 'royalmail')).toBe(true);
    expect(tokenOnBoundary('secure.hsbc-uk', 'hsbc')).toBe(true);
  });
  it('flags newly certified lookalikes, excludes brand-owned/allowlisted and benign names', () => {
    const at = '2026-12-28T00:40:00.000Z';
    const m = matchCtEntries([
      { index: 1, timestamp: at, names: ['royalmail-redelivery-fee.com', 'www.hsbc.co.uk', 'languageofgems.com', 'netflix-clone-demo.app', 'barclays-verify.online', 'lra.amazon', 'evri-parcel-uk.top', 'borders.nhs.scot', 'a1b2c3d4e5f6a7b8c9d0e1.royalmail-fee.com'] },
    ]);
    expect(m.map((x) => x.registrable).sort()).toEqual(['barclays-verify.online', 'evri-parcel-uk.top', 'royalmail-redelivery-fee.com']);
    expect(m.find((x) => x.registrable === 'evri-parcel-uk.top')).toMatchObject({ brandId: 'evri', issuedAt: at });
  });
  it('flags only the host when the brand token is in a subdomain, and skips brand country domains', () => {
    const m = matchCtEntries([{ index: 1, timestamp: '2026-12-28T00:40:00.000Z', names: ['royalmail-track.someapp.net', 'dpd.cz', 'amazon.de'] }]);
    expect(m.map((x) => x.registrable)).toEqual(['royalmail-track.someapp.net']);
  });
  it('produces low-confidence, expiring inferences labelled as early warning', () => {
    const m = matchCtEntries(parseDataTile(tile, 0));
    const obs = ctMatchesToObservations(m, 'test-log', NOW);
    expect(obs.length).toBe(2);
    for (const o of obs) {
      expect(o).toMatchObject({ verdict: 'suspicious', confidence: 'low', assertion: 'inference', category: 'lookalike_precampaign' });
      expect(String(o.metadata.label)).toMatch(/early warning signal/);
      expect(Date.parse(o.expiresAt) - NOW.getTime()).toBe(14 * 86_400_000);
    }
  });
});

describe('trend detection', () => {
  const ev = (hoursAgo: number, brand: string, n = 1): TrendEvent[] => Array.from({ length: n }, () => ({ at: new Date(NOW.getTime() - hoursAgo * 3_600_000).toISOString(), sourceId: 'src.test', brands: [brand] }));
  it('flags a surge against the 7-day baseline and ignores steady volume', () => {
    const events = [
      ...[30, 54, 78, 102, 126, 150, 174].flatMap((h) => ev(h, 'evri', 1)), // ~1/day baseline
      ...ev(2, 'evri', 6), // today: 6
      ...[30, 54, 78, 102, 126, 150, 174, 2].flatMap((h) => ev(h, 'hmrc', 3)), // steady 3/day
    ];
    const t = detectTrends(events, { now: NOW });
    expect(t.map((x) => x.key)).toEqual(['brand:evri']);
    expect(t[0]).toMatchObject({ current: 6, baselineMean: 1, label: 'early_warning_signal' });
  });
  it('ignores sources without a full baseline of history (first-ingest sampling artefact)', () => {
    const o = (sourceId: string, retrievedAt: string, observedAt: string) => ({ sourceId, indicatorType: 'url' as const, indicatorHash: Math.random().toString(16).slice(2).padEnd(64, '0'), verdict: 'malicious' as const, confidence: 'low' as const, assertion: 'allegation' as const, category: 'phishing' as const, brandId: 'evri', observedAt, retrievedAt, expiresAt: '2027-01-01T00:00:00.000Z', metadata: {} });
    const fresh = Array.from({ length: 10 }, () => o('src.new', NOW.toISOString(), new Date(NOW.getTime() - 3_600_000).toISOString()));
    expect(eventsWithHistory(fresh, [], NOW)).toHaveLength(0);
    const old = [o('src.old', '2026-12-01T00:00:00.000Z', '2026-12-27T23:00:00.000Z')];
    expect(eventsWithHistory([...fresh, ...old], [], NOW)).toHaveLength(1);
  });
  it('requires a minimum count', () => {
    expect(detectTrends(ev(1, 'dpd', 2), { now: NOW })).toHaveLength(0);
  });
});

describe('season calendar and scenario generator', () => {
  it('computes Black Friday and active moments', () => {
    expect(blackFriday(2026).toISOString().slice(0, 10)).toBe('2026-11-27');
    const ids = activeMoments(NOW).map((m) => m.moment.id);
    expect(ids).toEqual(expect.arrayContaining(['christmas-delivery-2026', 'boxing-day-sales-2026', 'winter-support-2026', 'sa-deadline-2027', 'price-cap-2027-1']));
  });
  it('ranks scenarios with evidence, labels them as scenarios and keeps diversity', () => {
    const s = generateScenarios({ now: NOW, ctLookalikesByBrand: { evri: 4 }, advisories: [{ title: 'Nearly 2,000 Self Assessment scams reported', link: 'https://www.gov.uk/x', tags: { brands: ['hmrc'], lures: ['tax_refund'], channels: [] } }] });
    expect(s.length).toBeGreaterThan(5);
    for (const x of s) {
      expect(x.label).toBe('scenario_not_prediction');
      expect(x.scoreLabel).toBe('priority_index_not_probability');
      expect(x.evidence.length).toBeGreaterThan(0);
    }
    const lureCounts = s.reduce<Record<string, number>>((a, x) => ({ ...a, [x.lure]: (a[x.lure] ?? 0) + 1 }), {});
    expect(Math.max(...Object.values(lureCounts))).toBeLessThanOrEqual(2);
    const top = s.slice(0, 6).map((x) => x.lure);
    expect(top).toContain('parcel_fee');
    expect(top).toContain('tax_refund');
    const evri = s.find((x) => x.brandId === 'evri')!;
    expect(evri.evidence.map((e) => e.kind)).toEqual(expect.arrayContaining(['ct_lookalike', 'season']));
    const hmrc = s.find((x) => x.brandId === 'hmrc')!;
    expect(hmrc.evidence.some((e) => e.kind === 'advisory' && e.ref === 'https://www.gov.uk/x')).toBe(true);
  });
});

describe('clustering', () => {
  it('groups same-brand listings into review candidates', () => {
    const base: FeedObservation = { sourceId: 'src.feed.phishstats', indicatorType: 'url', indicatorHash: '', canonical: '', verdict: 'malicious', confidence: 'medium', assertion: 'allegation', category: 'phishing', brandId: 'royalmail', observedAt: '2026-12-27T20:00:00.000Z', retrievedAt: NOW.toISOString(), expiresAt: '2027-01-01T00:00:00.000Z', metadata: { asn: 'AS64500' } };
    const obs = ['a', 'b', 'c'].map((c) => ({ ...base, indicatorHash: c.repeat(64) }));
    const c = clusterObservations(obs, { now: NOW });
    expect(c[0]).toMatchObject({ members: 3, status: 'candidate', brandId: 'royalmail' });
    expect(clusterObservations(obs.slice(0, 2), { now: NOW })).toHaveLength(0);
  });
});

describe('Jev ranking adapter', () => {
  const scenarios = generateScenarios({ now: NOW, limit: 4 });
  it('falls back to the deterministic order without a key', async () => {
    const r = await rankScenarios(scenarios, new JevRanker({}), NOW);
    expect(r.map((x) => x.id)).toEqual(scenarios.map((x) => x.id));
    expect(r.every((x) => x.rankSource === 'deterministic' && x.jevScore === null)).toBe(true);
  });
  it('uses Jev scores when every item is answered, sends a Bearer key and only scenario text', async () => {
    let body: { questions: Record<string, { instructions: string }>; model: string } | null = null;
    let auth = '';
    const f = (async (_u: RequestInfo | URL, init?: RequestInit) => {
      body = JSON.parse(String(init!.body));
      auth = (init!.headers as Record<string, string>).authorization ?? '';
      const answers = Object.fromEntries(Object.keys(body!.questions).map((k, i) => [k, { type: 'noul', noul: i === 3 ? 0.99 : 0.1 }]));
      return new Response(JSON.stringify({ answers }), { status: 200 });
    }) as typeof fetch;
    const r = await rankScenarios(scenarios, new JevRanker({ apiKey: 'tk', fetchImpl: f }), NOW);
    expect(auth).toBe('Bearer tk');
    expect(body!.model).toBe('jev-latest');
    expect(r[0]!.id).toBe(scenarios[3]!.id);
    expect(r[0]).toMatchObject({ rankSource: 'jev', jevScore: 0.99 });
    // verdict authority: scenarios carry no verdict field at all
    expect(Object.keys(r[0]!)).not.toContain('verdict');
  });
  it('partial or failed Jev answers fall back to deterministic', async () => {
    const partial = (async () => new Response(JSON.stringify({ answers: { item_0: { noul: 0.5 } } }))) as unknown as typeof fetch;
    expect((await rankScenarios(scenarios, new JevRanker({ apiKey: 'k', fetchImpl: partial }), NOW))[0]!.rankSource).toBe('deterministic');
    const down = (async () => new Response('err', { status: 500 })) as unknown as typeof fetch;
    expect((await rankScenarios(scenarios, new JevRanker({ apiKey: 'k', fetchImpl: down }), NOW))[0]!.rankSource).toBe('deterministic');
  });
});
