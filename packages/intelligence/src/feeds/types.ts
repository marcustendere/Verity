/**
 * Live intelligence feed contracts (docs/INTELLIGENCE_SOURCES.md).
 *
 * Feeds are ingested by bounded scheduled jobs, never in the request path.
 * Every record carries its source, retrieval time, expiry and a confidence
 * label. Feed listings are observations or allegations from that source; they
 * are not VERITY verdicts. The Safe Engine stays the verdict authority.
 */
export type IndicatorType = 'url' | 'domain' | 'email' | 'phone';
export type Confidence = 'high' | 'medium' | 'low';
export type FeedCategory = 'phishing' | 'malware' | 'unauthorised_firm' | 'lookalike_precampaign';
export type Assertion = 'observation' | 'inference' | 'allegation' | 'verified';

/** How we may use a source, decided from its published terms (see docs). */
export type UsePolicy =
  | 'enabled' // free, terms reviewed, usable without a key
  | 'needs_key' // free key/registration required; adapter runs only when the env var is set
  | 'needs_agreement'; // terms forbid our use without written permission; adapter disabled unless explicitly licensed

export type Redistribution = 'allowed' | 'allowed_with_attribution' | 'forbidden' | 'unclear';

export interface FeedSourceInfo {
  id: string; // e.g. src.feed.phishstats
  name: string;
  kind: 'indicator_feed' | 'advisory_feed' | 'ct_log' | 'registry_lookup';
  homepage: string;
  termsUrl: string;
  licence: string;
  attribution: string;
  redistribution: Redistribution;
  usePolicy: UsePolicy;
  /** Environment variables that must be set for the adapter to run. */
  requiredEnv: string[];
  /** Env var that, when set to "granted", records that written permission exists (needs_agreement only). */
  permissionEnv?: string;
  /** Minimum minutes between fetches the source asks for / we choose. */
  minIntervalMinutes: number;
  /** How long an ingested record stays active before TTL expiry. */
  ttlHours: number;
  reliability: Confidence;
  termsReviewedOn: string; // YYYY-MM-DD
}

/** A normalised indicator observation (maps to public.intelligence_observations). */
export interface FeedObservation {
  sourceId: string;
  indicatorType: IndicatorType;
  /** sha256 hex of the canonical indicator. The raw value is never persisted for URLs. */
  indicatorHash: string;
  /** Canonical value kept in memory only (for matching/enrichment within a run). */
  canonical: string;
  /** Registrable domain hash, so URL listings also match at domain level when appropriate. */
  domainHash?: string;
  verdict: 'malicious' | 'suspicious';
  confidence: Confidence;
  assertion: Assertion;
  category: FeedCategory;
  brandId?: string | null;
  observedAt: string; // when the source says it saw it
  retrievedAt: string; // when we fetched it
  expiresAt: string;
  /** Small, licence-safe metadata (no copied prose). */
  metadata: Record<string, string | number | boolean | null>;
}

/** A sourced advisory for Scam Radar: our own short summary + link, never copied text. */
export interface AdvisoryItem {
  id: string; // sourceId + hash(link)
  sourceId: string;
  title: string;
  link: string;
  publishedAt: string | null;
  retrievedAt: string;
  expiresAt: string;
  /** VERITY-written one-liner built from tags, not the source's prose. */
  summary: string;
  tags: { brands: string[]; lures: string[]; channels: string[] };
}

export interface FetchState {
  etag?: string;
  lastModified?: string;
  lastFetchedAt?: string;
}

export interface AdapterResult {
  sourceId: string;
  status: 'ok' | 'not_modified' | 'skipped' | 'error';
  reason?: string;
  observations: FeedObservation[];
  advisories: AdvisoryItem[];
  state?: FetchState;
  fetchedAt: string;
  durationMs: number;
  httpStatus?: number;
  /** Raw records seen before filtering/dedupe (for counts only). */
  rawCount: number;
}

export interface AdapterContext {
  env: Record<string, string | undefined>;
  now: () => Date;
  fetchImpl?: typeof fetch;
  state?: FetchState;
  log?: (msg: string, extra?: Record<string, unknown>) => void;
  /** Hard cap on records per run so a feed can never flood the store. */
  maxRecords?: number;
}

export interface FeedAdapter {
  readonly info: FeedSourceInfo;
  run(ctx: AdapterContext): Promise<AdapterResult>;
}

/** Decides whether an adapter may run with this environment. */
export function adapterGate(info: FeedSourceInfo, env: Record<string, string | undefined>): { allowed: boolean; reason?: string } {
  const missing = info.requiredEnv.filter((k) => !env[k]);
  if (missing.length) return { allowed: false, reason: `needs ${missing.join(', ')}` };
  if (info.usePolicy === 'needs_agreement' && (!info.permissionEnv || env[info.permissionEnv] !== 'granted')) {
    return { allowed: false, reason: `terms require written permission (set ${info.permissionEnv ?? 'a permission flag'}=granted only once obtained)` };
  }
  return { allowed: true };
}
