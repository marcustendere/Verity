import type { FetchState } from './types';

export const VERITY_USER_AGENT = 'VERITY-intel/0.2 (+https://github.com/marcustendere/Verity; fraud-protection research)';

export interface FeedFetchOptions {
  url: string;
  /** Hosts this request may reach (exact match). Prevents a feed redirecting us anywhere. */
  allowedHosts: string[];
  state?: FetchState;
  headers?: Record<string, string>;
  method?: 'GET' | 'POST';
  body?: string;
  timeoutMs?: number;
  retries?: number;
  maxBytes?: number;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

export interface FeedFetchResult {
  status: number;
  notModified: boolean;
  body: string;
  bytes?: Uint8Array;
  state: FetchState;
  attempts: number;
}

export class FeedHttpError extends Error {
  constructor(message: string, readonly status?: number, readonly retryable = false) {
    super(message);
  }
}

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Conditional GET with timeout, bounded retries (exponential backoff on
 * network errors / 429 / 5xx), ETag + If-Modified-Since, a host allowlist
 * that is re-checked on redirects, and a response size cap.
 */
export async function feedFetch(opts: FeedFetchOptions, binary = false): Promise<FeedFetchResult> {
  const f = opts.fetchImpl ?? fetch;
  const sleep = opts.sleep ?? defaultSleep;
  const retries = opts.retries ?? 2;
  const maxBytes = opts.maxBytes ?? 20 * 1024 * 1024;
  let attempt = 0;
  let lastErr: unknown;
  while (attempt <= retries) {
    attempt++;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 15_000);
    try {
      let url = opts.url;
      let res: Response | null = null;
      for (let hop = 0; hop < 4; hop++) {
        const host = new URL(url).hostname;
        if (!opts.allowedHosts.includes(host)) throw new FeedHttpError(`host not allowed: ${host}`);
        const headers: Record<string, string> = { 'user-agent': VERITY_USER_AGENT, accept: '*/*', ...(opts.headers ?? {}) };
        if (opts.state?.etag) headers['if-none-match'] = opts.state.etag;
        if (opts.state?.lastModified) headers['if-modified-since'] = opts.state.lastModified;
        res = await f(url, { method: opts.method ?? 'GET', headers, body: opts.body, redirect: 'manual', signal: ctrl.signal });
        if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
          url = new URL(res.headers.get('location')!, url).toString();
          continue;
        }
        break;
      }
      if (!res) throw new FeedHttpError('no response');
      const state: FetchState = {
        etag: res.headers.get('etag') ?? opts.state?.etag,
        lastModified: res.headers.get('last-modified') ?? opts.state?.lastModified,
        lastFetchedAt: new Date().toISOString(),
      };
      if (res.status === 304) return { status: 304, notModified: true, body: '', state, attempts: attempt };
      if (res.status === 429 || res.status >= 500) throw new FeedHttpError(`HTTP ${res.status}`, res.status, true);
      if (res.status >= 400) throw new FeedHttpError(`HTTP ${res.status}`, res.status, false);
      const len = Number(res.headers.get('content-length') ?? '0');
      if (len > maxBytes) throw new FeedHttpError(`response too large (${len} bytes)`);
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.byteLength > maxBytes) throw new FeedHttpError(`response too large (${buf.byteLength} bytes)`);
      return { status: res.status, notModified: false, body: binary ? '' : new TextDecoder().decode(buf), bytes: binary ? buf : undefined, state, attempts: attempt };
    } catch (e) {
      lastErr = e;
      const retryable = e instanceof FeedHttpError ? e.retryable : true; // network errors / aborts are retryable
      if (!retryable || attempt > retries) break;
      await sleep(Math.min(8000, 500 * 2 ** (attempt - 1)));
    } finally {
      clearTimeout(timer);
    }
  }
  if (lastErr instanceof Error) throw lastErr;
  throw new FeedHttpError('fetch failed');
}
