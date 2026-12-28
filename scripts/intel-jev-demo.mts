/**
 * Demo: rank the current early-warning scenarios with TypeSafe Jev and show the
 * deterministic order next to Jev's. Jev only re-orders scenarios; it never
 * touches verdicts. Uses TYPESAFE_API_KEY, or --keyless when a trusted gateway
 * injects auth (sandbox only). Reads the local intel cache produced by
 * `pnpm intel:refresh`.
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { detectTrends, eventsWithHistory, FileIntelStore, generateScenarios, JevRanker, rankScenarios } from '@verity/intelligence';

const args = new Set(process.argv.slice(2));
const out = process.argv.find((a) => a.startsWith('--out='))?.slice(6);
const keyless = args.has('--keyless');
const now = new Date();
const snap = await new FileIntelStore(join(process.env.VERITY_INTEL_CACHE_DIR || '.verity-intel-cache', 'store.json')).load();
const recent = (iso: string) => now.getTime() - Date.parse(iso) < 14 * 86_400_000;
const ct: Record<string, number> = {};
const feed: Record<string, number> = {};
for (const o of snap.observations) if (o.brandId && recent(o.observedAt)) (o.category === 'lookalike_precampaign' ? ct : feed)[o.brandId] = ((o.category === 'lookalike_precampaign' ? ct : feed)[o.brandId] ?? 0) + 1;
const trends = detectTrends(eventsWithHistory(snap.observations, snap.advisories, now), { now });
const scenarios = generateScenarios({ now, trends, ctLookalikesByBrand: ct, feedByBrand: feed, advisories: snap.advisories.filter((a) => recent(a.publishedAt ?? a.retrievedAt)), limit: 12 });
const t0 = Date.now();
const ranked = await rankScenarios(scenarios, new JevRanker({ apiKey: keyless ? undefined : process.env.TYPESAFE_API_KEY, allowKeyless: keyless, timeoutMs: 100_000 }), now);
const ms = Date.now() - t0;
const report = {
  runAt: now.toISOString(), jevLatencyMs: ms, rankSource: ranked[0]?.rankSource, inputs: { ctLookalikesByBrand: ct, feedByBrand: feed, trends: trends.map((t) => t.key), advisories: snap.advisories.length },
  deterministic: scenarios.map((s, i) => ({ rank: i + 1, id: s.id, title: s.title, score: s.score })),
  jev: ranked.map((s, i) => ({ rank: i + 1, id: s.id, title: s.title, jevScore: s.jevScore, deterministicScore: s.score, evidence: s.evidence.map((e) => `${e.kind}: ${e.detail}`) })),
};
for (const r of report.jev) console.info(`${String(r.rank).padStart(2)}. jev=${r.jevScore ?? '-'} det=${r.deterministicScore}  ${r.title}`);
console.info(`rankSource=${report.rankSource} latency=${ms}ms`);
if (out) writeFileSync(out, JSON.stringify(report, null, 2));
