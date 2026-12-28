import 'server-only';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { FEED_SOURCES, FileIntelStore, IndicatorIndex, SOURCES_NOT_WIRED, statusFromSnapshot, SupabaseIntelStore, type IntelSnapshot, type IntelStatus } from '@verity/intelligence';
import { serverEnv } from './env';

/**
 * Server-side access to the intelligence produced by the scheduled jobs.
 *
 * Latency rule: the scan request path NEVER waits on the network for feed
 * data. The snapshot is loaded in the background (local cache file or
 * Supabase) and the in-memory IndicatorIndex answers lookups in O(1).
 * A request that arrives before the first load simply sees no feed matches
 * (and the result says feed lookups were not available).
 */
const REFRESH_MS = 5 * 60_000;
let snapshot: IntelSnapshot | null = null;
let index: IndicatorIndex | null = null;
let loadedAt = 0;
let loading: Promise<void> | null = null;
let lastError: string | null = null;

function cacheFile(): string | null {
  const candidates = [process.env.VERITY_INTEL_CACHE_DIR, join(process.cwd(), '.verity-intel-cache'), resolve(process.cwd(), '../../.verity-intel-cache')].filter(Boolean) as string[];
  for (const dir of candidates) if (existsSync(join(dir, 'store.json'))) return join(dir, 'store.json');
  return null;
}

async function loadSnapshot(): Promise<void> {
  const env = serverEnv();
  try {
    const url = process.env.SUPABASE_URL || env.supabaseUrl;
    if (env.mode === 'supabase' && url && env.supabaseServiceRoleKey) snapshot = await new SupabaseIntelStore(url, env.supabaseServiceRoleKey).load();
    else {
      const f = cacheFile();
      snapshot = f ? await new FileIntelStore(f).load() : null;
    }
    index = snapshot ? new IndicatorIndex(snapshot.observations) : null;
    lastError = null;
  } catch (e) {
    lastError = e instanceof Error ? e.message : String(e);
  } finally {
    loadedAt = Date.now();
    loading = null;
  }
}

/** Kicks a background refresh when stale; never awaited by the scan path. */
export function ensureIntelFresh(): void {
  if (!loading && Date.now() - loadedAt > REFRESH_MS) loading = loadSnapshot();
}

/** For the scan path: returns the current index immediately (possibly null). */
export function currentIndex(): IndicatorIndex | null {
  ensureIntelFresh();
  return index;
}

/** For status pages (not latency critical): waits for the first load. */
export async function intelStatus(): Promise<IntelStatus & { sourceCatalogue: typeof catalogue; notWired: typeof SOURCES_NOT_WIRED; indexSize: number; lastError: string | null; storage: string }> {
  ensureIntelFresh();
  if (loading) await loading;
  const base: IntelStatus = snapshot ? statusFromSnapshot(snapshot, new Date()) : { generatedAt: new Date().toISOString(), sources: [], advisories: [], scenarios: [], clusters: [], jobs: [], counts: {} };
  const env = serverEnv();
  return { ...base, sourceCatalogue: catalogue, notWired: SOURCES_NOT_WIRED, indexSize: index?.size ?? 0, lastError, storage: env.mode === 'supabase' && env.supabaseServiceRoleKey ? 'supabase' : cacheFile() ? 'local-cache' : 'none' };
}

const catalogue = Object.values(FEED_SOURCES).map((s) => ({ id: s.id, name: s.name, kind: s.kind, homepage: s.homepage, termsUrl: s.termsUrl, licence: s.licence, attribution: s.attribution, usePolicy: s.usePolicy, redistribution: s.redistribution, requiredEnv: s.requiredEnv, termsReviewedOn: s.termsReviewedOn }));
