import { parse as parseDomain } from 'tldts';
import { analyseUrl, defang, embeddedRedirectTarget, normaliseUrl, type UrlSignal } from './url';
import { hostnameToUnicode } from './punycode';

/**
 * Website Inspector — static layer (Framework v2 §2, §8). Analyses the URL
 * string only; nothing is fetched. Live observations (redirect chain, DNS,
 * TLS) come from an isolated worker via `LiveInspection` and are optional.
 */
export interface RedirectHop {
  url: string; // defanged
  status: number | null;
  signals: UrlSignal[];
}

export interface LiveInspection {
  status: 'not_enabled' | 'completed' | 'blocked' | 'failed' | 'timeout';
  inspectedAt: string | null;
  worker: string | null;
  redirectChain: RedirectHop[];
  finalUrl: string | null;
  resolvedAddressCount: number | null;
  contentType: string | null;
  tls: 'not_observed' | 'https' | 'plain_http';
  notes: string[];
}

export interface StaticInspection {
  input: string;
  normalised: string | null;
  display: string | null;
  components: {
    scheme: string | null;
    hostname: string | null;
    unicodeHostname: string | null;
    registrableDomain: string | null;
    publicSuffix: string | null;
    subdomain: string | null;
    port: string | null;
    path: string | null;
    queryParameterCount: number;
    hasFragment: boolean;
  };
  embeddedRedirect: string | null;
  signals: UrlSignal[];
  parseError?: string;
}

export interface InspectionReport {
  static: StaticInspection;
  live: LiveInspection;
}

export function inspectUrlStatic(raw: string): StaticInspection {
  const a = analyseUrl(raw);
  const u = normaliseUrl(raw);
  const p = u ? parseDomain(u.hostname) : null;
  return {
    input: raw.slice(0, 2048),
    normalised: a.normalised,
    display: a.normalised ? defang(a.normalised) : null,
    components: {
      scheme: a.scheme,
      hostname: a.hostname ? defang(a.hostname) : null,
      unicodeHostname: a.hostname ? hostnameToUnicode(a.hostname) : null,
      registrableDomain: a.registrableDomain,
      publicSuffix: a.publicSuffix,
      subdomain: p?.subdomain || null,
      port: u?.port || null,
      path: u ? u.pathname.slice(0, 300) : null,
      queryParameterCount: u ? [...u.searchParams.keys()].length : 0,
      hasFragment: !!u?.hash,
    },
    embeddedRedirect: u ? embeddedRedirectTarget(u) : null,
    signals: a.signals,
    parseError: a.parseError,
  };
}

export function liveNotEnabled(): LiveInspection {
  return {
    status: 'not_enabled',
    inspectedAt: null,
    worker: null,
    redirectChain: [],
    finalUrl: null,
    resolvedAddressCount: null,
    contentType: null,
    tls: 'not_observed',
    notes: ['Live inspection is not enabled on this server. VERITY analysed the address itself but did not visit it.'],
  };
}
