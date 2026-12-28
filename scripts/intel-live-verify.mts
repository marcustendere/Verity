/**
 * Operator tool: one live pull of every free source, verify-only.
 * Persists NOTHING to the store. Writes a summary (counts, timestamps and, for
 * CT lookalikes only, defanged domain names from public CT logs) to --out.
 * Usage: tsx --tsconfig scripts/tsconfig.json scripts/intel-live-verify.ts --out=/tmp/verify.json [--sources=phishstats,govuk,ncsc,fca,ct] [--ct-tiles=64]
 */
import { writeFileSync } from 'node:fs';
import { defang } from '@verity/core';
import { DEFAULT_CT_LOGS, FcaWarningsAdapter, GovUkAdvisoryAdapter, matchCtEntries, NcscAdvisoryAdapter, PhishStatsAdapter, readRecentEntries, type FeedAdapter } from '@verity/intelligence';

const args = Object.fromEntries(process.argv.slice(2).map((a) => { const [k, v] = a.replace(/^--/, '').split('='); return [k, v ?? 'true']; })) as Record<string, string>;
const want = new Set((args.sources ?? 'phishstats,govuk,ncsc,fca,ct').split(','));
const out: Record<string, unknown> = { runAt: new Date().toISOString() };
const adapters: [string, FeedAdapter][] = [['phishstats', new PhishStatsAdapter()], ['govuk', new GovUkAdvisoryAdapter()], ['ncsc', new NcscAdvisoryAdapter()], ['fca', new FcaWarningsAdapter({ verifyOnly: true })]];
for (const [k, a] of adapters) {
  if (!want.has(k)) continue;
  const r = await a.run({ env: process.env, now: () => new Date() });
  const obsTimes = r.observations.map((o) => o.observedAt).sort();
  const byType: Record<string, number> = {};
  const byBrand: Record<string, number> = {};
  for (const o of r.observations) { byType[o.indicatorType] = (byType[o.indicatorType] ?? 0) + 1; if (o.brandId) byBrand[o.brandId] = (byBrand[o.brandId] ?? 0) + 1; }
  out[k] = { status: r.status, reason: r.reason, httpStatus: r.httpStatus, fetchedAt: r.fetchedAt, durationMs: r.durationMs, rawRecords: r.rawCount, observations: r.observations.length, byType, byBrand, newestObservedAt: obsTimes[obsTimes.length - 1], oldestObservedAt: obsTimes[0], advisories: r.advisories.map((x) => ({ title: x.title, link: x.link, publishedAt: x.publishedAt, tags: x.tags, summary: x.summary })) };
  console.info(k, r.status, r.rawCount, r.observations.length, r.advisories.length, r.reason ?? '');
}
if (want.has('ct')) {
  const ct: Record<string, unknown> = {};
  for (const log of DEFAULT_CT_LOGS) {
    const t0 = Date.now();
    const r = await readRecentEntries({ log, tiles: Number(args['ct-tiles'] ?? 64), offsetTiles: Number(args['ct-offset'] ?? 0), concurrency: 16, deadlineMs: 80_000 });
    const m = matchCtEntries(r.entries);
    const times = r.entries.map((e) => e.timestamp).sort();
    ct[log.name] = { treeSize: r.size, tilesRead: r.tilesRead, tileErrors: r.errors, certsScanned: r.entries.length, issuedFrom: times[0], issuedTo: times[times.length - 1], ms: Date.now() - t0, matches: m.map((x) => ({ domain: defang(x.name), registrable: defang(x.registrable), brandId: x.brandId, token: x.token, signals: x.signals, issuedAt: x.issuedAt, ctIndex: x.ctIndex })) };
    console.info('ct', log.name, r.entries.length, 'certs', m.length, 'matches', Date.now() - t0, 'ms');
  }
  out.ct = ct;
}
if (args.out) writeFileSync(args.out, JSON.stringify(out, null, 2));
