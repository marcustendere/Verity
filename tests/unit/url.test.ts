import { describe, expect, it } from 'vitest';
import { analyseUrl, decodePunycode, defang, extractUrls, hostnameToUnicode, levenshtein, normaliseUrl, skeleton } from '@verity/core';

const ids = (u: string) => analyseUrl(u).signals.map((s) => s.id);

describe('URL parsing and normalisation', () => {
  it('adds https to bare domains and lowercases host', () => {
    expect(normaliseUrl('Example.COM/path')?.toString()).toBe('https://example.com/path');
  });
  it('rejects garbage', () => {
    expect(normaliseUrl('not a url at all')).toBeNull();
    expect(analyseUrl('http://').parseError).toBeTruthy();
  });
  it('extracts scheme, www, bare and defanged URLs from text', () => {
    const urls = extractUrls('Go to https://a.example.com/x, or www.b.co.uk. Also royalmail-fee.com/pay and hxxps://evil[.]com/x');
    expect(urls).toEqual(expect.arrayContaining(['https://a.example.com/x', 'www.b.co.uk', 'royalmail-fee.com/pay', 'https://evil.com/x']));
  });
  it('does not treat emails or abbreviations as domains', () => {
    expect(extractUrls('email me at sam@example.com, e.g. tomorrow')).toEqual([]);
  });
  it('computes registrable domain with multi-part suffixes', () => {
    const a = analyseUrl('https://login.secure.barclays.co.uk.verify-account.co.uk/x');
    expect(a.registrableDomain).toBe('verify-account.co.uk');
  });
  it('defangs indicators', () => {
    expect(defang('https://evil.com')).toBe('hxxps://evil[.]com');
  });
});

describe('Punycode and homoglyphs', () => {
  it('decodes punycode labels', () => {
    expect(decodePunycode('mnchen-3ya')).toBe('münchen');
    expect(hostnameToUnicode('xn--pypal-4ve.com')).toBe('pаypal.com');
  });
  it('flags punycode hosts and homoglyph brand lookalikes', () => {
    const s = ids('https://xn--pypal-4ve.com/login');
    expect(s).toContain('url.punycode');
    expect(s).toContain('url.lookalike_homoglyph');
  });
  it('skeleton collapses look-alike characters', () => {
    expect(skeleton('paypa1')).toBe('paypal');
    expect(skeleton('rnonzo')).toBe('monzo');
    expect(levenshtein('barclays', 'barclavs')).toBe(1);
  });
});

describe('Brand lookalike detection', () => {
  it.each([
    ['https://paypa1.com', 'url.lookalike_homoglyph'],
    ['https://barclayss.co.uk', 'url.lookalike_typo'],
    ['https://santandor.co.uk', 'url.lookalike_typo'],
    ['https://royalmail-redelivery.com', 'url.brand_in_domain'],
    ['https://hmrc-refund.xyz', 'url.brand_in_domain'],
    ['https://evri.parcel-update.top', 'url.brand_in_domain'],
    ['https://paypal.com.secure-login.xyz', 'url.brand_in_domain'],
    ['https://natwest.online', 'url.brand_wrong_suffix'],
  ])('%s → %s', (u, id) => {
    expect(ids(u)).toContain(id);
  });

  it.each(['https://www.royalmail.com/track', 'https://www.gov.uk/check-state-pension', 'https://www.hsbc.co.uk', 'https://monzo.com'])(
    'official domain %s is context only',
    (u) => {
      const a = analyseUrl(u);
      expect(a.signals.map((s) => s.id)).toEqual(['url.official_domain']);
      expect(a.signals[0]!.strength).toBe('context');
    },
  );

  it('flags dangerous schemes, IPs, userinfo, shorteners, free hosting, ports and http', () => {
    expect(ids('javascript:alert(1)')).toContain('url.dangerous_scheme');
    expect(ids('http://192.168.0.1/login')).toContain('url.ip_host');
    expect(ids('https://www.barclays.co.uk@evil.top/x')).toContain('url.userinfo');
    expect(ids('https://bit.ly/abc')).toContain('url.shortener');
    expect(ids('https://my-bank-login.web.app')).toContain('url.free_hosting');
    expect(ids('https://shop.example.co.uk:8443/')).toContain('url.nonstandard_port');
    expect(ids('http://shop.example.co.uk/')).toContain('url.no_tls');
  });
});
