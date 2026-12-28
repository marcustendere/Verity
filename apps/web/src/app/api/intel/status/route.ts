import { NextResponse } from 'next/server';
import { intelStatus } from '@/lib/intel';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * Public intelligence status: per-source freshness ("last updated"), official
 * advisories (title, link, VERITY summary) and early-warning scenarios.
 * No indicator values or hashes are ever returned here.
 */
export async function GET() {
  const s = await intelStatus();
  return NextResponse.json(
    {
      generatedAt: s.generatedAt,
      storage: s.storage,
      sources: s.sourceCatalogue.map((c) => {
        const h = s.sources.find((x) => x.sourceId === c.id);
        return { id: c.id, name: c.name, kind: c.kind, usePolicy: c.usePolicy, attribution: c.attribution, termsUrl: c.termsUrl, lastUpdated: h?.lastSuccessAt ?? null, lastStatus: h?.lastStatus ?? 'never' };
      }),
      advisories: s.advisories.map((a) => ({ id: a.id, sourceId: a.sourceId, title: a.title, link: a.link, publishedAt: a.publishedAt, retrievedAt: a.retrievedAt, summary: a.summary, tags: a.tags })),
      scenarios: s.scenarios.map((x) => ({ id: x.id, title: x.title, advice: x.advice, label: x.label, rankSource: x.rankSource, evidence: x.evidence.map((e) => ({ kind: e.kind, detail: e.detail, ref: e.ref ?? null })) })),
    },
    { headers: { 'cache-control': 'public, max-age=120' } },
  );
}
