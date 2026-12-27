import { analyseUrl, defang, type LiveInspection } from '@verity/core';
import { assertSafeOutboundUrl, safeFetch, SsrfError, type Resolver } from '@verity/security';

/**
 * Live URL inspection. MUST run in an isolated worker (services/url-inspector)
 * with egress controls, never in the main API process. Every hop is
 * re-validated (protocol, port, DNS → no private/loopback/link-local/metadata
 * addresses), redirects are manual and capped, responses are size- and
 * time-limited, and no cookies or credentials are ever sent. Page content is
 * not executed or rendered; only the status, headers and redirect chain are
 * recorded.
 *
 * Residual risk: DNS can change between validation and connection (rebinding).
 * The worker's network egress policy must also block private ranges; see
 * docs/THREAT_MODEL.md.
 */
export interface LiveInspectOptions {
  resolve: Resolver;
  fetchImpl?: typeof fetch;
  maxRedirects?: number;
  timeoutMs?: number;
  worker?: string;
}

export async function inspectUrlLive(raw: string, opts: LiveInspectOptions): Promise<LiveInspection> {
  const f = opts.fetchImpl ?? fetch;
  const chain: LiveInspection['redirectChain'] = [];
  const notes: string[] = [];
  let current = raw;
  let resolvedCount = 0;
  const base = { inspectedAt: new Date().toISOString(), worker: opts.worker ?? 'local-guarded', tls: 'not_observed' as const };
  try {
    for (let hop = 0; hop <= (opts.maxRedirects ?? 5); hop++) {
      const url = await assertSafeOutboundUrl(current, { resolve: async (h) => { const a = await opts.resolve(h); resolvedCount += a.length; return a; }, allowHttp: true, allowedPorts: [80, 443] });
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 5000);
      let res: Response;
      try {
        res = await f(url.toString(), {
          method: 'GET',
          redirect: 'manual',
          signal: controller.signal,
          credentials: 'omit',
          headers: { 'user-agent': 'VERITY-URL-Inspector/0.1 (+safety analysis; no tracking)', accept: 'text/html,*/*;q=0.1' },
        });
      } finally {
        clearTimeout(timer);
      }
      chain.push({ url: defang(url.toString()), status: res.status, signals: analyseUrl(url.toString()).signals.filter((s) => s.strength !== 'context') });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) break;
        current = new URL(loc, url).toString();
        continue;
      }
      // Do not read or keep the body beyond a small bounded sample (discarded).
      await res.body?.cancel().catch(() => undefined);
      return { ...base, status: 'completed', redirectChain: chain, finalUrl: defang(url.toString()), resolvedAddressCount: resolvedCount, contentType: res.headers.get('content-type'), tls: url.protocol === 'https:' ? 'https' : 'plain_http', notes: [...notes, 'TLS certificate details are not available from this inspector.'] };
    }
    return { ...base, status: 'blocked', redirectChain: chain, finalUrl: null, resolvedAddressCount: resolvedCount, contentType: null, notes: ['Too many redirects; inspection stopped.'] };
  } catch (e) {
    if (e instanceof SsrfError) return { ...base, status: 'blocked', redirectChain: chain, finalUrl: null, resolvedAddressCount: resolvedCount, contentType: null, notes: [`Inspection refused for safety: ${e.message}.`] };
    if ((e as Error).name === 'AbortError') return { ...base, status: 'timeout', redirectChain: chain, finalUrl: null, resolvedAddressCount: resolvedCount, contentType: null, notes: ['The site did not respond in time.'] };
    return { ...base, status: 'failed', redirectChain: chain, finalUrl: null, resolvedAddressCount: resolvedCount, contentType: null, notes: ['The site could not be reached.'] };
  }
}

/**
 * Adapter used by the main app: calls a separately deployed isolated
 * inspector worker over HTTPS with a shared secret. The main app never fetches
 * target URLs itself.
 */
export class RemoteUrlInspector {
  constructor(private endpoint: string, private secret: string, private resolve: Resolver, private fetchImpl?: typeof fetch) {}
  async inspect(url: string): Promise<LiveInspection> {
    const host = new URL(this.endpoint).hostname;
    try {
      const res = await safeFetch(this.endpoint, {
        resolve: this.resolve,
        allowedHosts: [host],
        timeoutMs: 12_000,
        maxRedirects: 0,
        fetchImpl: this.fetchImpl,
        init: { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${this.secret}` }, body: JSON.stringify({ url }) },
      });
      if (res.status !== 200) throw new Error('worker error');
      return JSON.parse(res.body) as LiveInspection;
    } catch {
      return { status: 'failed', inspectedAt: new Date().toISOString(), worker: host, redirectChain: [], finalUrl: null, resolvedAddressCount: null, contentType: null, tls: 'not_observed', notes: ['The isolated inspector was unavailable. Showing static analysis only.'] };
    }
  }
}
