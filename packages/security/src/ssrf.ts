/**
 * SSRF defences for the (rare) server-side outbound requests VERITY makes,
 * e.g. to configured intelligence-provider APIs. VERITY NEVER fetches
 * user-supplied URLs; this guard exists so that any future outbound call is
 * forced through protocol, port, DNS/IP, redirect and timeout checks.
 */
export type Resolver = (hostname: string) => Promise<string[]>;

export class SsrfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfError';
  }
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}
function inCidr(ip: string, cidr: string): boolean {
  const [range, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(range!) & mask);
}

const BLOCKED_V4 = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
  '224.0.0.0/4', '240.0.0.0/4', '255.255.255.255/32',
];

export function isPrivateAddress(ip: string): boolean {
  const v = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) {
    if (v.split('.').some((o) => Number(o) > 255)) return true;
    return BLOCKED_V4.some((c) => inCidr(v, c));
  }
  if (v.includes(':')) {
    if (v === '::' || v === '::1') return true;
    const mapped = v.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (mapped) return isPrivateAddress(mapped[1]!);
    if (/^(fc|fd)/.test(v)) return true; // unique local
    if (/^fe[89ab]/.test(v)) return true; // link-local
    if (/^ff/.test(v)) return true; // multicast
    if (/^(2001:db8|64:ff9b)/.test(v)) return true;
    return false;
  }
  return true; // unknown format: block
}

export interface OutboundPolicy {
  allowedHosts?: string[];
  allowedPorts?: number[];
  /** Permit plain http (only for the isolated URL inspector; provider calls stay https-only). */
  allowHttp?: boolean;
  resolve: Resolver;
}

export async function assertSafeOutboundUrl(raw: string, policy: OutboundPolicy): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SsrfError('Invalid URL');
  }
  if (url.protocol !== 'https:' && !(policy.allowHttp && url.protocol === 'http:')) throw new SsrfError('Only https is allowed');
  if (url.username || url.password) throw new SsrfError('Credentials in URL are not allowed');
  const port = url.port ? Number(url.port) : url.protocol === 'http:' ? 80 : 443;
  if (!(policy.allowedPorts ?? [443]).includes(port)) throw new SsrfError('Port not allowed');
  const host = url.hostname.toLowerCase();
  if (policy.allowedHosts && !policy.allowedHosts.some((h) => host === h || host.endsWith(`.${h}`))) {
    throw new SsrfError('Host not on allowlist');
  }
  if (/^[\d.]+$/.test(host) || host.includes(':') || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local')) {
    if (isPrivateAddress(host) || !/^[\d.]+$/.test(host)) throw new SsrfError('Private or local address');
  }
  const addrs = await policy.resolve(host);
  if (!addrs.length) throw new SsrfError('Host did not resolve');
  if (addrs.some(isPrivateAddress)) throw new SsrfError('Host resolves to a private address');
  return url;
}

export interface SafeFetchOptions extends OutboundPolicy {
  timeoutMs?: number;
  maxRedirects?: number;
  maxBytes?: number;
  init?: RequestInit;
  fetchImpl?: typeof fetch;
}

/** fetch() with SSRF validation on every hop, manual redirects, timeout and size cap. */
export async function safeFetch(raw: string, opts: SafeFetchOptions): Promise<{ status: number; body: string; url: string }> {
  const f = opts.fetchImpl ?? fetch;
  let current = raw;
  for (let hop = 0; hop <= (opts.maxRedirects ?? 2); hop++) {
    const url = await assertSafeOutboundUrl(current, opts);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 5000);
    try {
      const res = await f(url.toString(), { ...opts.init, redirect: 'manual', signal: controller.signal });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) throw new SsrfError('Redirect without location');
        current = new URL(loc, url).toString();
        continue;
      }
      const text = await res.text();
      if (text.length > (opts.maxBytes ?? 1_000_000)) throw new SsrfError('Response too large');
      return { status: res.status, body: text, url: url.toString() };
    } finally {
      clearTimeout(timer);
    }
  }
  throw new SsrfError('Too many redirects');
}
