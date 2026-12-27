import { parse as parseDomain } from 'tldts';
import { BRANDS, type Brand } from './brands';
import { hostnameToUnicode } from './punycode';

/**
 * URL and domain analysis. Pure string analysis only: VERITY never fetches,
 * resolves or opens user-supplied URLs.
 */

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
  'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc', 'bl.ink', 'lnkd.in', 's.id', 'v.gd', 'qrco.de', 'shorturl.gg',
]);

/** TLDs disproportionately used in phishing campaigns. A weak signal only. */
export const HIGH_ABUSE_TLDS = new Set([
  'top', 'xyz', 'icu', 'zip', 'mov', 'click', 'live', 'cyou', 'buzz', 'rest', 'monster', 'sbs', 'cfd',
  'quest', 'bond', 'lol', 'support', 'help', 'win', 'loan', 'work', 'gq', 'tk', 'ml', 'cf', 'ga', 'info', 'online', 'site', 'shop', 'vip',
]);

/** Free hosting / site-builder / tunnelling platforms commonly abused to host phishing pages. */
export const FREE_HOSTING_SUFFIXES = [
  'web.app', 'firebaseapp.com', 'weebly.com', 'wixsite.com', 'pages.dev', 'netlify.app', 'vercel.app',
  'github.io', 'blogspot.com', 'ngrok-free.app', 'ngrok.io', 'glitch.me', '000webhostapp.com', 'r2.dev',
  'workers.dev', 'webflow.io', 'square.site', 'godaddysites.com', 'replit.app', 'onrender.com',
];

export const EXECUTABLE_EXTENSIONS = new Set(['apk', 'exe', 'msi', 'scr', 'bat', 'cmd', 'js', 'jar', 'vbs', 'ps1', 'dmg', 'pkg', 'iso', 'img', 'hta', 'lnk', 'xapk', 'appx']);

const REDIRECT_PARAMS = /^(url|u|redirect|redirect_uri|redirect_url|next|target|dest|destination|continue|return|returnurl|goto|link|r|q)$/i;

/** Finds a host embedded in a redirect-style query parameter (e.g. ?url=https://evil.example). */
export function embeddedRedirectTarget(url: URL): string | null {
  for (const [k, v] of url.searchParams) {
    if (!REDIRECT_PARAMS.test(k)) continue;
    const m = v.match(/^(?:https?:)?\/\/([^/?#\s]+)/i) ?? v.match(/^(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/?#]|$)/i);
    if (m) return m[1]!.toLowerCase().replace(/^www\./, '').split('@').pop()!.split(':')[0]!;
  }
  return null;
}

const PATH_LURE_WORDS = /(log-?in|sign-?in|verify|verification|secure|update|confirm|account|redeliver|reschedule|refund|unlock|wallet|billing|payment|suspend)/i;

const HOMOGLYPHS: Record<string, string> = {
  '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't', '@': 'a', '$': 's', '|': 'l', '!': 'i',
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ԁ: 'd', ɡ: 'g', ո: 'n', ս: 'u', ʏ: 'y', ӏ: 'l',
  à: 'a', á: 'a', â: 'a', ä: 'a', å: 'a', è: 'e', é: 'e', ê: 'e', ë: 'e', ì: 'i', í: 'i', î: 'i', ï: 'i',
  ò: 'o', ó: 'o', ô: 'o', ö: 'o', ù: 'u', ú: 'u', û: 'u', ü: 'u', ñ: 'n', ç: 'c', ı: 'i', ł: 'l',
};

/** Reduces a label to a "visual skeleton" so that paypa1 / pаypal (Cyrillic а) / rnonzo compare equal to paypal / monzo. */
export function skeleton(label: string): string {
  let s = '';
  for (const ch of label.toLowerCase()) s += HOMOGLYPHS[ch] ?? ch;
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd').replace(/[-_.]/g, '');
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(cur[j - 1]! + 1, prev[j]! + 1, prev[j - 1]! + cost);
    }
    prev = cur;
  }
  return prev[b.length]!;
}

/** Makes a URL or domain safe to display (non-clickable). */
export function defang(value: string): string {
  return value.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}

export function hostMatchesDomain(host: string, domain: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  return h === domain || h.endsWith(`.${domain}`);
}

export function isIpAddress(host: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (/^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(':')) return true;
  // Integer / hex encoded IPv4 such as http://3232235777 or 0xC0A80001
  if (/^(0x[0-9a-f]+|\d{8,10})$/i.test(host)) return true;
  return false;
}

export type UrlSignalStrength = 'strong' | 'meaningful' | 'weak' | 'context';

export interface UrlSignal {
  id: string;
  strength: UrlSignalStrength;
  label: string;
  detail: string;
  brandId?: string;
}

export interface UrlAnalysis {
  input: string;
  normalised: string | null;
  scheme: string | null;
  hostname: string | null;
  unicodeHostname: string | null;
  registrableDomain: string | null;
  publicSuffix: string | null;
  officialBrand: Brand | null;
  signals: UrlSignal[];
  parseError?: string;
}

/** Parses a URL-like string without network access. Adds https:// to bare domains. */
export function normaliseUrl(raw: string): URL | null {
  const trimmed = raw.trim().replace(/[)\].,;:!?'"»]+$/, '');
  if (!trimmed) return null;
  const candidate =
    /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) || /^(mailto|tel|sms|javascript|data|vbscript|file|ftp):/i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
  try {
    return new URL(candidate);
  } catch {
    return null;
  }
}

function brandForHost(host: string): Brand | null {
  for (const b of BRANDS) {
    if (b.officialDomains.some((d) => hostMatchesDomain(host, d))) {
      // gov.uk hosts are shared by many departments; only claim the brand if specific.
      if (b.officialDomains.includes('gov.uk') && b.id !== 'govuk') continue;
      return b;
    }
  }
  return null;
}

export function analyseUrl(raw: string): UrlAnalysis {
  const signals: UrlSignal[] = [];
  const base: UrlAnalysis = {
    input: raw,
    normalised: null,
    scheme: null,
    hostname: null,
    unicodeHostname: null,
    registrableDomain: null,
    publicSuffix: null,
    officialBrand: null,
    signals,
  };

  const lower = raw.trim().toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('vbscript:')) {
    signals.push({
      id: 'url.dangerous_scheme',
      strength: 'strong',
      label: 'Link runs code instead of opening a page',
      detail: `This link uses the "${lower.split(':')[0]}:" scheme, which can run code in your browser. Legitimate messages do not send links like this.`,
    });
    return { ...base, scheme: lower.split(':')[0] ?? null };
  }

  const url = normaliseUrl(raw);
  if (!url || !url.hostname) {
    return { ...base, parseError: 'Could not read this as a web address.' };
  }
  const scheme = url.protocol.replace(':', '');
  if (!['http', 'https'].includes(scheme)) {
    signals.push({
      id: 'url.unusual_scheme',
      strength: 'meaningful',
      label: 'Unusual link type',
      detail: `This link uses "${scheme}:" rather than a normal web address.`,
    });
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const unicodeHost = hostnameToUnicode(host);
  const parsed = parseDomain(host);
  const registrable = parsed.domain ?? null;
  const labelNoSuffix = parsed.domainWithoutSuffix ?? '';
  const result: UrlAnalysis = {
    ...base,
    normalised: url.toString(),
    scheme,
    hostname: host,
    unicodeHostname: unicodeHost,
    registrableDomain: registrable,
    publicSuffix: parsed.publicSuffix ?? null,
    officialBrand: null,
  };

  if (url.username || url.password || /^[^/]*@/.test(raw.replace(/^[a-z]+:\/\//i, ''))) {
    signals.push({
      id: 'url.userinfo',
      strength: 'strong',
      label: 'Link hides its real destination',
      detail: `Text before an "@" in a web address is ignored by browsers, so the link really goes to ${defang(host)}. This trick is used to disguise phishing links.`,
    });
  }

  if (isIpAddress(host)) {
    signals.push({
      id: 'url.ip_host',
      strength: 'meaningful',
      label: 'Link uses a raw IP address',
      detail: 'Genuine organisations almost always use a named website address, not a number.',
    });
    return result;
  }

  const official = brandForHost(host);
  const govuk = hostMatchesDomain(host, 'gov.uk');
  if (official || govuk) {
    result.officialBrand = official;
    signals.push({
      id: 'url.official_domain',
      strength: 'context',
      label: govuk ? 'Address is on gov.uk' : `Address matches ${official!.name}'s known domain`,
      detail:
        'The web address belongs to a known official domain. This is reassuring context, not a guarantee: always check the full address yourself and be wary of unexpected requests even on real sites.',
      brandId: official?.id,
    });
  }

  if (host.includes('xn--') || unicodeHost !== host) {
    signals.push({
      id: 'url.punycode',
      strength: 'meaningful',
      label: 'Address uses international characters',
      detail: `The address displays as "${unicodeHost}" but is really "${defang(host)}". Look-alike characters are used to imitate real brands.`,
    });
  }

  if (!official && !govuk) {
    // Brand impersonation via lookalike or embedded brand token.
    const labels = host.split('.');
    const sk = skeleton(hostnameToUnicode(labelNoSuffix));
    for (const brand of BRANDS) {
      let matched: UrlSignal | null = null;
      for (const od of brand.officialDomains) {
        if (od === 'gov.uk') continue;
        const odLabel = parseDomain(od).domainWithoutSuffix ?? od;
        if (odLabel.length < 3) continue;
        const odSk = skeleton(odLabel);
        const dist = levenshtein(sk, odSk);
        if (sk === odSk && labelNoSuffix !== odLabel) {
          matched = {
            id: 'url.lookalike_homoglyph',
            strength: 'strong',
            label: `Imitates ${brand.name}'s web address`,
            detail: `"${unicodeHost}" is made to look like ${od} using look-alike characters, but it is a different website.`,
            brandId: brand.id,
          };
        } else if (sk === odSk && labelNoSuffix === odLabel) {
          matched = {
            id: 'url.brand_wrong_suffix',
            strength: 'strong',
            label: `Uses ${brand.name}'s name on a different domain ending`,
            detail: `${defang(registrable ?? host)} is not one of ${brand.name}'s known domains (${brand.officialDomains.join(', ')}).`,
            brandId: brand.id,
          };
        } else if (odSk.length >= 5 && dist > 0 && dist <= (odSk.length >= 8 ? 2 : 1)) {
          matched = {
            id: 'url.lookalike_typo',
            strength: 'strong',
            label: `Very similar to ${brand.name}'s web address`,
            detail: `"${registrable}" differs from ${od} by ${dist} character${dist > 1 ? 's' : ''}. Typo-style addresses are a common phishing trick.`,
            brandId: brand.id,
          };
        }
        if (matched) break;
      }
      if (!matched) {
        const token = brand.domainTokens.find((t) =>
          labels.some((l) => skeleton(hostnameToUnicode(l)).includes(skeleton(t))),
        );
        if (token) {
          matched = {
            id: 'url.brand_in_domain',
            strength: 'strong',
            label: `Uses "${brand.name}" in an unofficial address`,
            detail: `The address contains "${token}" but the real website is ${defang(registrable ?? host)}, which is not one of ${brand.name}'s known domains.`,
            brandId: brand.id,
          };
        }
      }
      if (matched) {
        signals.push(matched);
        break;
      }
    }
  }

  const suffix = (parsed.publicSuffix ?? '').split('.').pop() ?? '';
  if (!official && !govuk && HIGH_ABUSE_TLDS.has(suffix)) {
    signals.push({
      id: 'url.high_abuse_tld',
      strength: 'weak',
      label: `Domain ending ".${suffix}" is often abused`,
      detail: 'Many legitimate sites use this ending too; on its own this means little.',
    });
  }

  if (registrable && URL_SHORTENERS.has(registrable)) {
    signals.push({
      id: 'url.shortener',
      strength: 'weak',
      label: 'Shortened link hides the destination',
      detail: `${defang(registrable)} is a link shortener. VERITY does not open links, so the final destination was not checked.`,
    });
  }

  const freeHost = FREE_HOSTING_SUFFIXES.find((s) => hostMatchesDomain(host, s));
  if (freeHost) {
    signals.push({
      id: 'url.free_hosting',
      strength: 'weak',
      label: 'Hosted on a free website platform',
      detail: `Pages on ${freeHost} can be created by anyone in minutes. Banks and government services do not use them for logins or payments.`,
    });
  }

  const subdomainDepth = parsed.subdomain ? parsed.subdomain.split('.').filter(Boolean).length : 0;
  if (subdomainDepth >= 3) {
    signals.push({
      id: 'url.deep_subdomains',
      strength: 'weak',
      label: 'Unusually long address',
      detail: `The real website is ${defang(registrable ?? host)}; the extra words in front are there to look convincing.`,
    });
  }

  if (scheme === 'http') {
    signals.push({
      id: 'url.no_tls',
      strength: 'weak',
      label: 'Not a secure (https) link',
      detail: 'Information sent to this address would not be encrypted.',
    });
  }

  if (url.port && !['80', '443'].includes(url.port)) {
    signals.push({
      id: 'url.nonstandard_port',
      strength: 'weak',
      label: 'Unusual port number in the address',
      detail: `The link points to port ${url.port}, which normal websites rarely use.`,
    });
  }

  const ext = url.pathname.toLowerCase().match(/\.([a-z0-9]{2,5})$/)?.[1];
  if (ext && EXECUTABLE_EXTENSIONS.has(ext)) {
    signals.push({
      id: 'url.executable_download',
      strength: 'strong',
      label: `Link downloads a .${ext} file`,
      detail: `The address ends in ".${ext}", a file type that can install software or run code. Never open files from unexpected messages.`,
    });
  }
  const embedded = embeddedRedirectTarget(url);
  if (embedded && !hostMatchesDomain(embedded, host)) {
    signals.push({
      id: 'url.embedded_redirect',
      strength: 'meaningful',
      label: 'Link carries another web address inside it',
      detail: `This address contains a second destination (${defang(embedded)}). Open redirects are used to make a link look like it belongs to a trusted site.`,
    });
  }

  if (!official && !govuk && PATH_LURE_WORDS.test(url.pathname + url.search)) {
    signals.push({
      id: 'url.lure_path',
      strength: 'weak',
      label: 'Address mentions logging in, verifying or payment',
      detail: 'Phishing pages often use words like "verify", "login" or "redeliver" in the address.',
    });
  }

  return result;
}

/** Finds URLs and bare domains in free text. Returns unique raw matches in order. */
export function extractUrls(text: string): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  const add = (v: string) => {
    const cleaned = v.replace(/[)\].,;:!?'"»]+$/, '');
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      found.push(cleaned);
    }
  };
  const schemeRe = /\b(?:https?:\/\/|hxxps?:\/\/|www\.)[^\s<>"'`]+/gi;
  for (const m of text.matchAll(schemeRe)) add(m[0].replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.'));
  const dangerRe = /\b(?:javascript|data):[^\s<>"'`]+/gi;
  for (const m of text.matchAll(dangerRe)) add(m[0]);
  // Bare domains like "royalmail-redelivery.com/track" (skip emails).
  const bareRe = /(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.)+(?:xn--[a-z0-9-]+|[a-z]{2,24}))(\/[^\s<>"'`]*)?/gi;
  for (const m of text.matchAll(bareRe)) {
    const hostPart = m[1]!;
    const idx = m.index ?? 0;
    const before = text.slice(Math.max(0, idx - 8), idx);
    if (/https?:\/\/$|www\.$/i.test(before) || /\/\/[^\s]*$/.test(before)) continue;
    const p = parseDomain(hostPart);
    if (!p.domain || !p.isIcann) continue;
    if ([...seen].some((s) => s.includes(hostPart.toLowerCase()))) continue;
    add(m[0]);
  }
  return found;
}
