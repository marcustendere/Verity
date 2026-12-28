import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { ClusterCandidate } from '../early-warning/cluster';
import type { Scenario } from '../early-warning/scenarios';
import { defang } from '@verity/core';
import type { AdvisoryItem, FeedObservation, FetchState } from './types';

/** What we persist for an observation: the hash, never the raw URL. */
export type StoredObservation = Omit<FeedObservation, 'canonical'> & {
  /** Defanged display value, kept ONLY for domain-level early-warning items (public CT data). */
  display?: string;
};

export interface SourceRun {
  sourceId: string;
  startedAt: string;
  status: 'ok' | 'not_modified' | 'skipped' | 'error';
  reason?: string;
  rawCount: number;
  upserted: number;
  durationMs: number;
  httpStatus?: number;
}

export interface JobAudit { job: string; startedAt: string; finishedAt: string; outcome: 'success' | 'error' | 'skipped'; detail: Record<string, unknown> }

export interface SourceHealth { sourceId: string; lastRunAt: string | null; lastStatus: SourceRun['status'] | 'never'; lastSuccessAt: string | null; lastReason?: string; activeRecords: number }

export interface IntelSnapshot {
  version: 1;
  observations: StoredObservation[];
  advisories: AdvisoryItem[];
  scenarios: Scenario[];
  clusters: ClusterCandidate[];
  state: Record<string, FetchState>;
  runs: SourceRun[];
  jobs: JobAudit[];
  updatedAt: string | null;
}

export interface IntelStore {
  load(): Promise<IntelSnapshot>;
  getState(sourceId: string): Promise<FetchState | undefined>;
  setState(sourceId: string, state: FetchState): Promise<void>;
  upsertObservations(obs: FeedObservation[]): Promise<number>;
  upsertAdvisories(items: AdvisoryItem[]): Promise<number>;
  recordRun(run: SourceRun): Promise<void>;
  saveScenarios(s: Scenario[]): Promise<void>;
  saveClusters(c: ClusterCandidate[]): Promise<void>;
  audit(a: JobAudit): Promise<void>;
  expire(now: Date): Promise<{ observations: number; advisories: number }>;
  /** Marks CT lookalikes that a phishing/regulator feed also lists as corroborated (confidence medium). */
  corroborate(): Promise<number>;
  flush(): Promise<void>;
}

export const emptySnapshot = (): IntelSnapshot => ({ version: 1, observations: [], advisories: [], scenarios: [], clusters: [], state: {}, runs: [], jobs: [], updatedAt: null });

export function toStored(o: FeedObservation): StoredObservation {
  const { canonical, ...rest } = o;
  return o.indicatorType === 'domain' && o.category === 'lookalike_precampaign' ? { ...rest, display: defang(canonical) } : rest;
}

const obsKey = (o: { sourceId: string; indicatorType: string; indicatorHash: string }) => `${o.sourceId}|${o.indicatorType}|${o.indicatorHash}`;

/** In-memory store (tests) with optional JSON persistence (local cache, gitignored). */
export class MemoryIntelStore implements IntelStore {
  protected snap: IntelSnapshot;
  constructor(initial?: IntelSnapshot) {
    this.snap = initial ?? emptySnapshot();
  }
  async load() { return this.snap; }
  async getState(id: string) { return this.snap.state[id]; }
  async setState(id: string, s: FetchState) { this.snap.state[id] = s; }
  async upsertObservations(obs: FeedObservation[]) {
    const m = new Map(this.snap.observations.map((o) => [obsKey(o), o]));
    for (const o of obs) m.set(obsKey(o), toStored(o));
    this.snap.observations = [...m.values()];
    return obs.length;
  }
  async upsertAdvisories(items: AdvisoryItem[]) {
    const m = new Map(this.snap.advisories.map((a) => [a.id, a]));
    for (const a of items) m.set(a.id, a);
    this.snap.advisories = [...m.values()];
    return items.length;
  }
  async recordRun(r: SourceRun) { this.snap.runs = [...this.snap.runs, r].slice(-500); }
  async saveScenarios(s: Scenario[]) { this.snap.scenarios = s; }
  async saveClusters(c: ClusterCandidate[]) { this.snap.clusters = c; }
  async audit(a: JobAudit) { this.snap.jobs = [...this.snap.jobs, a].slice(-500); }
  async expire(now: Date) {
    const t = now.toISOString();
    const o0 = this.snap.observations.length;
    const a0 = this.snap.advisories.length;
    this.snap.observations = this.snap.observations.filter((o) => o.expiresAt > t);
    this.snap.advisories = this.snap.advisories.filter((a) => a.expiresAt > t);
    return { observations: o0 - this.snap.observations.length, advisories: a0 - this.snap.advisories.length };
  }
  async corroborate() {
    const feedHashes = new Set(this.snap.observations.filter((o) => o.category !== 'lookalike_precampaign').flatMap((o) => [o.domainHash, o.indicatorType === 'domain' ? o.indicatorHash : undefined]).filter(Boolean) as string[]);
    let n = 0;
    this.snap.observations = this.snap.observations.map((o) => {
      if (o.category === 'lookalike_precampaign' && feedHashes.has(o.indicatorHash) && o.metadata.corroborated !== true) {
        n++;
        return { ...o, confidence: 'medium' as const, metadata: { ...o.metadata, corroborated: true } };
      }
      return o;
    });
    return n;
  }
  async flush() { this.snap.updatedAt = new Date().toISOString(); }
}

export class FileIntelStore extends MemoryIntelStore {
  constructor(private readonly file: string) {
    super(existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as IntelSnapshot) : emptySnapshot());
  }
  override async flush() {
    await super.flush();
    mkdirSync(dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.snap));
    renameSync(tmp, this.file);
    // A small status file the web app reads for health/freshness (no indicator data).
    writeFileSync(join(dirname(this.file), 'status.json'), JSON.stringify(statusFromSnapshot(this.snap, new Date()), null, 2));
  }
}

export interface IntelStatus {
  generatedAt: string;
  sources: SourceHealth[];
  advisories: AdvisoryItem[];
  scenarios: Scenario[];
  clusters: Omit<ClusterCandidate, 'memberHashes'>[];
  jobs: JobAudit[];
  counts: Record<string, number>;
}

export function sourceHealth(snap: IntelSnapshot, now: Date): SourceHealth[] {
  const ids = new Set([...snap.runs.map((r) => r.sourceId)]);
  const t = now.toISOString();
  return [...ids].sort().map((id) => {
    const runs = snap.runs.filter((r) => r.sourceId === id);
    const last = runs[runs.length - 1];
    const lastOk = [...runs].reverse().find((r) => r.status === 'ok' || r.status === 'not_modified');
    return { sourceId: id, lastRunAt: last?.startedAt ?? null, lastStatus: last?.status ?? 'never', lastSuccessAt: lastOk?.startedAt ?? null, lastReason: last?.reason, activeRecords: snap.observations.filter((o) => o.sourceId === id && o.expiresAt > t).length + snap.advisories.filter((a) => a.sourceId === id && a.expiresAt > t).length };
  });
}

export function statusFromSnapshot(snap: IntelSnapshot, now: Date): IntelStatus {
  const t = now.toISOString();
  const counts: Record<string, number> = {};
  for (const o of snap.observations) if (o.expiresAt > t) counts[o.sourceId] = (counts[o.sourceId] ?? 0) + 1;
  return {
    generatedAt: t,
    sources: sourceHealth(snap, now),
    advisories: [...snap.advisories].filter((a) => a.expiresAt > t).sort((a, b) => (b.publishedAt ?? '').localeCompare(a.publishedAt ?? '')).slice(0, 30),
    scenarios: snap.scenarios.slice(0, 20),
    clusters: snap.clusters.slice(0, 20).map(({ memberHashes, ...c }) => { void memberHashes; return c; }),
    jobs: snap.jobs.slice(-30),
    counts,
  };
}
