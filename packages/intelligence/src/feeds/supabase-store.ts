import type { ClusterCandidate } from '../early-warning/cluster';
import type { Scenario } from '../early-warning/scenarios';
import { emptySnapshot, toStored, type IntelSnapshot, type IntelStore, type JobAudit, type SourceRun } from './store';
import type { AdvisoryItem, FeedObservation, FetchState } from './types';

/**
 * Supabase (PostgREST) store used by the scheduled refresh when
 * SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY are set. Service-role only, server-side only.
 * Tables come from supabase/migrations/20261228000001_intel_feeds.sql.
 */
export class SupabaseIntelStore implements IntelStore {
  private readonly base: string;
  constructor(url: string, private readonly serviceKey: string, private readonly fetchImpl: typeof fetch = fetch) {
    if (!url || !serviceKey) throw new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required');
    this.base = `${url.replace(/\/$/, '')}/rest/v1`;
  }
  private async req(path: string, init: RequestInit & { prefer?: string } = {}) {
    const res = await this.fetchImpl(`${this.base}${path}`, {
      ...init,
      headers: { apikey: this.serviceKey, authorization: `Bearer ${this.serviceKey}`, 'content-type': 'application/json', ...(init.prefer ? { prefer: init.prefer } : {}), ...(init.headers ?? {}) },
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`Supabase ${init.method ?? 'GET'} ${path.split('?')[0]} -> ${res.status}`);
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }
  private async upsert(table: string, rows: unknown[], onConflict: string) {
    for (let i = 0; i < rows.length; i += 500) {
      await this.req(`/${table}?on_conflict=${onConflict}`, { method: 'POST', body: JSON.stringify(rows.slice(i, i + 500)), prefer: 'resolution=merge-duplicates,return=minimal' });
    }
  }
  async load(): Promise<IntelSnapshot> {
    const now = new Date().toISOString();
    const snap = emptySnapshot();
    const obs = (await this.req(`/intelligence_observations?select=*&expires_at=gt.${encodeURIComponent(now)}&limit=50000`)) as Record<string, unknown>[];
    snap.observations = obs.map((r) => ({
      sourceId: String(r.source_id), indicatorType: r.indicator_type as FeedObservation['indicatorType'], indicatorHash: String(r.indicator_hash), domainHash: (r.domain_hash as string) ?? undefined,
      verdict: r.verdict as FeedObservation['verdict'], confidence: r.confidence_label as FeedObservation['confidence'], assertion: (r.assertion as FeedObservation['assertion']) ?? 'allegation', category: (r.category as FeedObservation['category']) ?? 'phishing',
      brandId: (r.brand_id as string) ?? null, observedAt: String(r.observed_at), retrievedAt: String(r.retrieved_at ?? r.observed_at), expiresAt: String(r.expires_at), metadata: (r.metadata as FeedObservation['metadata']) ?? {}, display: (r.display_value as string) ?? undefined,
    }));
    snap.advisories = ((await this.req(`/intel_advisories?select=*&expires_at=gt.${encodeURIComponent(now)}&order=published_at.desc&limit=500`)) as Record<string, unknown>[]).map((r) => ({ id: String(r.id), sourceId: String(r.source_id), title: String(r.title), link: String(r.link), publishedAt: (r.published_at as string) ?? null, retrievedAt: String(r.retrieved_at), expiresAt: String(r.expires_at), summary: String(r.summary), tags: r.tags as AdvisoryItem['tags'] }));
    const states = (await this.req('/intel_feed_state?select=*')) as { source_id: string; etag: string | null; last_modified: string | null; last_fetched_at: string | null }[];
    for (const s of states) snap.state[s.source_id] = { etag: s.etag ?? undefined, lastModified: s.last_modified ?? undefined, lastFetchedAt: s.last_fetched_at ?? undefined };
    const runs = (await this.req('/intel_source_runs?select=*&order=started_at.desc&limit=300')) as { source_id: string; started_at: string; status: SourceRun['status']; reason: string | null; raw_count: number; upserted: number; duration_ms: number; http_status: number | null }[];
    snap.runs = runs.reverse().map((r) => ({ sourceId: r.source_id, startedAt: r.started_at, status: r.status, reason: r.reason ?? undefined, rawCount: r.raw_count, upserted: r.upserted, durationMs: r.duration_ms, httpStatus: r.http_status ?? undefined }));
    snap.scenarios = ((await this.req('/intel_scenarios?select=payload&order=rank.asc&limit=50')) as { payload: Scenario }[]).map((r) => r.payload);
    snap.clusters = ((await this.req('/intel_clusters?select=payload&status=eq.candidate&order=members.desc&limit=50')) as { payload: ClusterCandidate }[]).map((r) => r.payload);
    const jobs = (await this.req('/intel_job_runs?select=*&order=started_at.desc&limit=30')) as { job: string; started_at: string; finished_at: string; outcome: JobAudit['outcome']; detail: Record<string, unknown> }[];
    snap.jobs = jobs.reverse().map((j) => ({ job: j.job, startedAt: j.started_at, finishedAt: j.finished_at, outcome: j.outcome, detail: j.detail }));
    return snap;
  }
  async getState(id: string): Promise<FetchState | undefined> {
    const rows = (await this.req(`/intel_feed_state?source_id=eq.${encodeURIComponent(id)}&select=*`)) as { etag: string | null; last_modified: string | null; last_fetched_at: string | null }[];
    const r = rows[0];
    return r ? { etag: r.etag ?? undefined, lastModified: r.last_modified ?? undefined, lastFetchedAt: r.last_fetched_at ?? undefined } : undefined;
  }
  async setState(id: string, s: FetchState) {
    await this.upsert('intel_feed_state', [{ source_id: id, etag: s.etag ?? null, last_modified: s.lastModified ?? null, last_fetched_at: s.lastFetchedAt ?? null }], 'source_id');
  }
  async upsertObservations(obs: FeedObservation[]) {
    const rows = obs.map(toStored).map((o) => ({ source_id: o.sourceId, indicator_type: o.indicatorType, indicator_hash: o.indicatorHash, domain_hash: o.domainHash ?? null, verdict: o.verdict, confidence_label: o.confidence, assertion: o.assertion, category: o.category, brand_id: o.brandId ?? null, observed_at: o.observedAt, retrieved_at: o.retrievedAt, expires_at: o.expiresAt, metadata: o.metadata, display_value: o.display ?? null }));
    await this.upsert('intelligence_observations', rows, 'source_id,indicator_type,indicator_hash');
    // Lookalike early-warning items are also linked into the shared Trust Graph as low-confidence inferences.
    const graph = obs.filter((o) => o.category === 'lookalike_precampaign' && o.brandId).map((o) => ({ domain: o.canonical, domain_sha256: o.indicatorHash, brand_id: o.brandId, source_id: o.sourceId, observed_at: o.observedAt, valid_until: o.expiresAt }));
    for (let i = 0; i < graph.length; i += 200) await this.req('/rpc/intel_link_lookalikes', { method: 'POST', body: JSON.stringify({ items: graph.slice(i, i + 200) }) });
    return rows.length;
  }
  async upsertAdvisories(items: AdvisoryItem[]) {
    await this.upsert('intel_advisories', items.map((a) => ({ id: a.id, source_id: a.sourceId, title: a.title, link: a.link, published_at: a.publishedAt, retrieved_at: a.retrievedAt, expires_at: a.expiresAt, summary: a.summary, tags: a.tags })), 'id');
    return items.length;
  }
  async recordRun(r: SourceRun) {
    await this.req('/intel_source_runs', { method: 'POST', body: JSON.stringify({ source_id: r.sourceId, started_at: r.startedAt, status: r.status, reason: r.reason?.slice(0, 300) ?? null, raw_count: r.rawCount, upserted: r.upserted, duration_ms: r.durationMs, http_status: r.httpStatus ?? null }), prefer: 'return=minimal' });
  }
  async saveScenarios(s: Scenario[]) {
    await this.req('/intel_scenarios?id=neq.__none__', { method: 'DELETE', prefer: 'return=minimal' });
    if (s.length) await this.req('/intel_scenarios', { method: 'POST', body: JSON.stringify(s.map((x, i) => ({ id: x.id, rank: i + 1, rank_source: x.rankSource ?? 'deterministic', payload: x }))), prefer: 'return=minimal' });
  }
  async saveClusters(c: ClusterCandidate[]) {
    await this.upsert('intel_clusters', c.map((x) => ({ id: x.id, status: 'candidate', members: x.members, payload: x })), 'id');
  }
  async audit(a: JobAudit) {
    await this.req('/intel_job_runs', { method: 'POST', body: JSON.stringify({ job: a.job, started_at: a.startedAt, finished_at: a.finishedAt, outcome: a.outcome, detail: a.detail }), prefer: 'return=minimal' });
  }
  async expire(now: Date) {
    const r = (await this.req('/rpc/intel_expire', { method: 'POST', body: JSON.stringify({ at: now.toISOString() }) })) as { observations: number; advisories: number } | null;
    return r ?? { observations: 0, advisories: 0 };
  }
  async corroborate() {
    const r = (await this.req('/rpc/intel_corroborate', { method: 'POST', body: '{}' })) as number | null;
    return typeof r === 'number' ? r : 0;
  }
  async flush() {}
}
