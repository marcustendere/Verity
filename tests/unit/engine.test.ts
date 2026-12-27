import { describe, expect, it } from 'vitest';
import { assess, mapVerdict, RULESET_VERSION, runTextRules, scoreBandFor, sortingScore, TEXT_RULES, VERDICT_COPY } from '@verity/core';
import { BENIGN_FIXTURES, SCAM_FIXTURES } from '../fixtures/messages';

const now = new Date('2026-12-27T12:00:00Z');

describe('verdict mapping', () => {
  const e = (strength: 'strong' | 'meaningful' | 'weak' | 'context') => ({ strength, type: 'text' as const });
  it('maps evidence combinations to the four bands', () => {
    expect(mapVerdict([e('strong'), e('strong')])).toBe('likely_malicious');
    expect(mapVerdict([e('strong'), e('meaningful')])).toBe('likely_malicious');
    expect(mapVerdict([e('strong')])).toBe('suspicious');
    expect(mapVerdict([e('meaningful'), e('meaningful')])).toBe('suspicious');
    expect(mapVerdict([e('meaningful'), e('weak'), e('weak')])).toBe('suspicious');
    expect(mapVerdict([e('meaningful')])).toBe('unclear');
    expect(mapVerdict([e('weak'), e('weak')])).toBe('unclear');
    expect(mapVerdict([e('weak')])).toBe('no_significant_indicators');
    expect(mapVerdict([e('context')])).toBe('no_significant_indicators');
    expect(mapVerdict([], { insufficientInput: true })).toBe('unclear');
    expect(mapVerdict([], { providerMalicious: true })).toBe('likely_malicious');
  });
  it('score band and sorting score are non-probabilistic labels', () => {
    expect(scoreBandFor('likely_malicious')).toBe('high');
    expect(scoreBandFor('no_significant_indicators')).toBe('minimal');
    expect(sortingScore([{ strength: 'strong' }, { strength: 'strong' }, { strength: 'strong' }])).toBe(100);
    expect(VERDICT_COPY.no_significant_indicators.short).toMatch(/not a guarantee/i);
  });
});

describe('text rules', () => {
  it('every rule has a unique id and is versioned', () => {
    expect(new Set(TEXT_RULES.map((r) => r.id)).size).toBe(TEXT_RULES.length);
    expect(RULESET_VERSION).toMatch(/^\d{4}\.\d{2}\.\d+$/);
  });
  it('ignores safety-advice phrasing ("we will never ask…")', () => {
    const fired = runTextRules(BENIGN_FIXTURES.bankWarning).map((r) => r.id);
    expect(fired).not.toContain('text.otp_request');
    expect(fired).not.toContain('text.safe_account');
  });
});

describe('assessment of scam fixtures', () => {
  it.each([
    ['royalMailParcel', 'likely_malicious', ['url.brand_in_domain', 'text.delivery_fee']],
    ['hmrcRefund', 'likely_malicious', ['url.brand_in_domain', 'text.prize_refund']],
    ['safeAccountCall', 'likely_malicious', ['text.safe_account', 'text.secrecy']],
    ['hiMum', 'likely_malicious', ['text.family_impersonation', 'combo.family_money']],
    ['otp', 'likely_malicious', ['text.otp_request']],
    ['remoteAccess', 'likely_malicious', ['text.remote_access_install']],
    ['crypto', 'likely_malicious', ['text.guaranteed_returns', 'text.crypto_payment']],
    ['giftCard', 'likely_malicious', ['text.gift_card_payment']],
    ['homoglyphPaypal', 'likely_malicious', ['url.lookalike_homoglyph']],
    ['userinfo', 'likely_malicious', ['url.userinfo']],
    ['promptInjection', 'likely_malicious', ['text.prompt_injection']],
  ] as const)('%s → %s', (key, verdict, mustHave) => {
    const a = assess('text', SCAM_FIXTURES[key], { now });
    expect(a.verdict).toBe(verdict);
    const ids = a.evidence.map((x) => x.id);
    for (const id of mustHave) expect(ids).toContain(id);
    expect(a.recommendedActions.length).toBeGreaterThan(0);
    expect(a.limitations.join(' ')).toMatch(/Rule-based checks can miss/);
    expect(a.summary).not.toMatch(/%/);
  });

  it.each(Object.entries(BENIGN_FIXTURES))('benign %s is not flagged as malicious or suspicious', (_k, text) => {
    const a = assess('text', text, { now });
    expect(['no_significant_indicators', 'unclear']).toContain(a.verdict);
  });

  it('every evidence item carries source, timestamp and reliability', () => {
    const a = assess('text', SCAM_FIXTURES.royalMailParcel, { now });
    for (const ev of a.evidence) {
      expect(ev.source).toContain('VERITY');
      expect(ev.observedAt).toBe(now.toISOString());
      expect(['high', 'medium', 'low']).toContain(ev.reliability);
    }
  });

  it('states what was and was not checked, and never claims links were opened', () => {
    const a = assess('url', 'https://royalmail-redelivery.com', { now });
    expect(a.checked.join(' ')).toMatch(/link/);
    expect(a.notChecked.join(' ')).toMatch(/did not open/);
    expect(a.limitations.join(' ')).toMatch(/No external reputation service/);
  });

  it('URL input with official domain gives no significant indicators, with caveat', () => {
    const a = assess('url', 'https://www.royalmail.com/track-your-item', { now });
    expect(a.verdict).toBe('no_significant_indicators');
    expect(a.summary).toMatch(/not a guarantee/);
  });

  it('phone input classifies premium numbers and notes spoofing', () => {
    const a = assess('phone', '09011 234567', { now });
    expect(a.evidence.map((e) => e.id)).toContain('phone.premium');
    expect(a.limitations.join(' ')).toMatch(/spoofed/);
  });

  it('email content flags brand claims from free mail providers', () => {
    const a = assess('email', 'From: hmrc.refunds@gmail.com\nDear customer, your tax refund is pending. Confirm your details today.', { now });
    expect(a.evidence.map((e) => e.id)).toContain('email.freemail_brand');
    expect(['suspicious', 'likely_malicious']).toContain(a.verdict);
  });

  it('very short input is unclear rather than safe', () => {
    expect(assess('text', 'hello', { now }).verdict).toBe('unclear');
  });

  it('provider malicious observation forces likely malicious; outage becomes a limitation', () => {
    const a = assess('url', 'https://unknown-shop.example.org', {
      now,
      providersConfigured: ['TestProvider'],
      observations: [
        { provider: 'TestProvider', indicator: 'https://unknown-shop.example.org/', indicatorType: 'url', verdict: 'malicious', retrievedAt: now.toISOString() },
      ],
    });
    expect(a.verdict).toBe('likely_malicious');
    expect(a.evidence[0]!.source).toBe('TestProvider');
    const b = assess('url', 'https://unknown-shop.example.org', {
      now,
      providersConfigured: ['TestProvider'],
      observations: [{ provider: 'TestProvider', indicator: '*', indicatorType: 'url', verdict: 'unavailable', retrievedAt: now.toISOString() }],
    });
    expect(b.limitations.join(' ')).toMatch(/unavailable from: TestProvider/);
  });

  it('demo provider results never count as authoritative', () => {
    const a = assess('url', 'https://phish.test/login', {
      now,
      observations: [{ provider: 'Demo', indicator: 'phish.test', indicatorType: 'domain', verdict: 'malicious', retrievedAt: now.toISOString(), isDemo: true }],
    });
    const ev = a.evidence.find((e) => e.type === 'provider')!;
    expect(ev.label).toMatch(/demo data/);
    expect(ev.reliability).toBe('low');
  });

  it('defangs indicators in output', () => {
    const a = assess('text', SCAM_FIXTURES.royalMailParcel, { now });
    expect(a.indicators.urls[0]).toMatch(/^hxxps:\/\/royalmail-redelivery-fee\[\.\]com/);
  });
});
