import { clusterObservations } from '../early-warning/cluster';
import { ctMatchesToObservations, matchCtEntries } from '../early-warning/ct-watcher';
import { DEFAULT_CT_LOGS, readRecentEntries, type CtLogConfig } from '../early-warning/ct-log';
import { generateScenarios } from '../early-warning/scenarios';
import { detectTrends, type TrendEvent } from '../early-warning/trends';
import type { FeedAdapter } from '../feeds/types';
import type { IntelStore, JobAudit, StoredObservation } from '../feeds/store';
import { rankClusters, rankScenarios, type JevRanker } from '../jev';

/**
 * The "24/7 agentic team", implemented as BOUNDED scheduled jobs:
 *   ingest → ct_watch → enrich → cluster → scenario_rank → expire
 * Each job has a time budget, writes an audit record, and only reads public
 * sources and writes VERITY's own store. No job takes an external action
 * (no reporting, takedowns, messages or payments) and none can change policy.
 */
export type JobName = 'ingest' | 'ct_watch' | 'enrich' | 'cluster' | 'scenario_rank' | 'expire';

export interface JobContext {
  store: IntelStore;
  env: Record<string, string | undefined>;
  now: () => Date;
  adapters?: FeedAdapter[];
  fetchImpl?: typeof fetch;
  jev?: JevRanker | null;
  ctLogs?: CtLogConfig[];
  ctTiles?: number;
  /** Verify-only: fetch and count but persist nothing. */
  dryRun?: boolean;
  log?: (line: string) => void;
}

export interface JobResult { job: JobName; outcome: JobAudit['outcome']; detail: Record<string, unknown>; durationMs: number }

async function withAudit(name: JobName, ctx: JobContext, budgetMs: number, fn: () => Promise<Record<string, unknown>>): Promise<JobResult> {
  const started = ctx.now();
  const t0 = Date.now();
  let outcome: JobAudit['outcome'] = 'success';
  let detail: Record<string, unknown>;
  try {
    detail = await Promise.race([fn(), new Promise<never>((_, rej) => setTimeout(() => rej(new Error(`job exceeded budget of ${budgetMs} ms`)), budgetMs))]);
  } catch (e) {
    outcome = 'error';
    detail = { error: e instanceof Error ? e.message : String(e) };
  }
  const audit: JobAudit = { job: name, startedAt: started.toISOString(), finishedAt: ctx.now().toISOString(), outcome, detail };
  if (!ctx.dryRun) await ctx.store.audit(audit);
  // Logs carry counts and statuses only: never indicator values (CI logs on a public repo are public).
  ctx.log?.(`[intel] job=${name} outcome=${outcome} ${JSON.stringify(detail)}`);
  return { job: name, outcome, detail, durationMs: Date.now() - t0 };
}

export function runIngest(ctx: JobContext): Promise<JobResult> {
  return withAudit('ingest', ctx, 10 * 60_000, async () => {
    const perSource: Record<string, unknown> = {};
    await Promise.all((ctx.adapters ?? []).map(async (a) => {
      const state = await ctx.store.getState(a.info.id);
      const started = ctx.now().toISOString();
      const r = await a.run({ env: ctx.env, now: ctx.now, fetchImpl: ctx.fetchImpl, state });
      let upserted = 0;
      if (!ctx.dryRun && r.status === 'ok') {
        upserted = (await ctx.store.upsertObservations(r.observations)) + (await ctx.store.upsertAdvisories(r.advisories));
      }
      if (!ctx.dryRun && r.state && (r.status === 'ok' || r.status === 'not_modified')) await ctx.store.setState(a.info.id, r.state);
      if (!ctx.dryRun && r.status !== 'skipped') await ctx.store.recordRun({ sourceId: a.info.id, startedAt: started, status: r.status, reason: r.reason, rawCount: r.rawCount, upserted, durationMs: r.durationMs, httpStatus: r.httpStatus });
      perSource[a.info.id] = { status: r.status, reason: r.reason, raw: r.rawCount, observations: r.observations.length, advisories: r.advisories.length, upserted, ms: r.durationMs };
    }));
    return { sources: perSource };
  });
}

export function runCtWatch(ctx: JobContext): Promise<JobResult> {
  return withAudit('ct_watch', ctx, 8 * 60_000, async () => {
    const logs = ctx.ctLogs ?? DEFAULT_CT_LOGS;
    const out: Record<string, unknown> = {};
    for (const log of logs) {
      const started = ctx.now().toISOString();
      const t0 = Date.now();
      try {
        const r = await readRecentEntries({ log, tiles: ctx.ctTiles ?? 64, fetchImpl: ctx.fetchImpl, deadlineMs: 3 * 60_000 });
        const matches = matchCtEntries(r.entries);
        const obs = ctMatchesToObservations(matches, log.name, ctx.now());
        if (!ctx.dryRun) {
          await ctx.store.upsertObservations(obs);
          await ctx.store.recordRun({ sourceId: 'src.ct.letsencrypt-sycamore', startedAt: started, status: 'ok', rawCount: r.entries.length, upserted: obs.length, durationMs: Date.now() - t0 });
        }
        const times = r.entries.map((e) => e.timestamp).sort();
        out[log.name] = { certsScanned: r.entries.length, tilesRead: r.tilesRead, tileErrors: r.errors, matches: matches.length, from: times[0], to: times[times.length - 1] };
      } catch (e) {
        if (!ctx.dryRun) await ctx.store.recordRun({ sourceId: 'src.ct.letsencrypt-sycamore', startedAt: started, status: 'error', reason: e instanceof Error ? e.message : String(e), rawCount: 0, upserted: 0, durationMs: Date.now() - t0 });
        out[log.name] = { error: e instanceof Error ? e.message : String(e) };
      }
    }
    return out;
  });
}

/** Corroboration: a CT lookalike that also appears in a phishing feed is marked corroborated (still not a verdict). */
export function runEnrich(ctx: JobContext): Promise<JobResult> {
  return withAudit('enrich', ctx, 2 * 60_000, async () => {
    const corroborated = ctx.dryRun ? 0 : await ctx.store.corroborate();
    const snap = await ctx.store.load();
    return { lookalikesCorroboratedByFeeds: corroborated, activeObservations: snap.observations.length };
  });
}

export function eventsFromSnapshot(obs: StoredObservation[], advisories: { publishedAt: string | null; retrievedAt: string; sourceId: string; tags: { brands: string[]; lures: string[]; channels: string[] } }[]): TrendEvent[] {
  return [
    ...obs.map((o) => ({ at: o.observedAt, sourceId: o.sourceId, brands: o.brandId ? [o.brandId] : [], categories: [o.category] })),
    ...advisories.map((a) => ({ at: a.publishedAt ?? a.retrievedAt, sourceId: a.sourceId, brands: a.tags.brands, lures: a.tags.lures, channels: a.tags.channels })),
  ];
}

/**
 * Only sources with a full baseline of history take part in trend detection.
 * A feed that returns "the newest N records" would otherwise look like a surge
 * on its first ingest (sampling artefact, not a real trend).
 */
export function eventsWithHistory(obs: StoredObservation[], advisories: Parameters<typeof eventsFromSnapshot>[1], now: Date, baselineHours = 8 * 24): TrendEvent[] {
  const firstSeen = new Map<string, number>();
  for (const o of obs) firstSeen.set(o.sourceId, Math.min(firstSeen.get(o.sourceId) ?? Infinity, Date.parse(o.retrievedAt)));
  const cutoff = now.getTime() - baselineHours * 3_600_000;
  return eventsFromSnapshot(obs.filter((o) => (firstSeen.get(o.sourceId) ?? Infinity) <= cutoff), advisories);
}

export function runCluster(ctx: JobContext): Promise<JobResult> {
  return withAudit('cluster', ctx, 2 * 60_000, async () => {
    const snap = await ctx.store.load();
    const clusters = clusterObservations(snap.observations.map((o) => ({ ...o, canonical: '' })), { now: ctx.now() });
    const ranked = await rankClusters(clusters, ctx.jev ?? null);
    if (!ctx.dryRun) await ctx.store.saveClusters(ranked);
    return { candidates: ranked.length, rankedBy: ranked.some((c) => c.jevScore !== null) ? 'jev' : 'deterministic' };
  });
}

export function runScenarioRank(ctx: JobContext): Promise<JobResult> {
  return withAudit('scenario_rank', ctx, 3 * 60_000, async () => {
    const snap = await ctx.store.load();
    const now = ctx.now();
    const recent = (iso: string) => now.getTime() - Date.parse(iso) < 14 * 86_400_000;
    const trends = detectTrends(eventsWithHistory(snap.observations, snap.advisories, now), { now });
    const ctByBrand: Record<string, number> = {};
    const feedByBrand: Record<string, number> = {};
    for (const o of snap.observations) {
      if (!o.brandId || !recent(o.observedAt)) continue;
      const m = o.category === 'lookalike_precampaign' ? ctByBrand : feedByBrand;
      m[o.brandId] = (m[o.brandId] ?? 0) + 1;
    }
    const scenarios = generateScenarios({ now, trends, ctLookalikesByBrand: ctByBrand, feedByBrand, advisories: snap.advisories.filter((a) => recent(a.publishedAt ?? a.retrievedAt)), limit: 15 });
    const ranked = await rankScenarios(scenarios, ctx.jev ?? null, now);
    if (!ctx.dryRun) await ctx.store.saveScenarios(ranked);
    return { trends: trends.length, scenarios: ranked.length, rankedBy: ranked[0]?.rankSource ?? 'none' };
  });
}

export function runExpire(ctx: JobContext): Promise<JobResult> {
  return withAudit('expire', ctx, 60_000, async () => (ctx.dryRun ? { skipped: 'dry run' } : await ctx.store.expire(ctx.now())));
}

export const PIPELINE: JobName[] = ['ingest', 'ct_watch', 'enrich', 'cluster', 'scenario_rank', 'expire'];

export async function runPipeline(ctx: JobContext, jobs: JobName[] = PIPELINE): Promise<JobResult[]> {
  const fns: Record<JobName, (c: JobContext) => Promise<JobResult>> = { ingest: runIngest, ct_watch: runCtWatch, enrich: runEnrich, cluster: runCluster, scenario_rank: runScenarioRank, expire: runExpire };
  const results: JobResult[] = [];
  for (const j of jobs) results.push(await fns[j](ctx));
  if (!ctx.dryRun) await ctx.store.flush();
  return results;
}
