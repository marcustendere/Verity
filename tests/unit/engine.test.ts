import { describe, expect, it } from 'vitest';
import { assess, AssessmentSchema, mapVerdict, POLICY_VERSION, riskIndex, RULESET_VERSION, runTextRules, TEXT_RULES, VERDICT_COPY } from '@verity/core';
import { BENIGN_FIXTURES, SCAM_FIXTURES } from '../fixtures/messages';

const now = new Date('2026-12-27T12:00:00Z');

describe('verdict mapping (Safe Engine policy v2)', () => {
  const e = (strength: 'strong' | 'meaningful' | 'weak' | 'context', id?: string) => ({ strength, id });
  it('maps evidence combinations to the v2 verdict states', () => {
    expect(mapVerdict([e('strong'), e('strong')])).toBe('high_risk');
    expect(mapVerdict([e('strong'), e('meaningful')])).toBe('high_risk');
    expect(mapVerdict([e('strong', 'text.otp_request')])).toBe('high_risk');
    expect(mapVerdict([e('strong')])).toBe('suspicious');
    expect(mapVerdict([e('meaningful')])).toBe('suspicious');
    expect(mapVerdict([e('weak'), e('weak')])).toBe('suspicious');
    expect(mapVerdict([e('weak')])).toBe('no_known_threat');
    expect(mapVerdict([e('context')])).toBe('no_known_threat');
    expect(mapVerdict([], { insufficientInput: true })).toBe('unable_to_assess');
    expect(mapVerdict([], { confirmedByAuthority: true })).toBe('confirmed_threat');
  });
  it('risk index is a bounded heuristic, labelled non-probabilistic', () => {
    expect(riskIndex([{ strength: 'strong' }, { strength: 'strong' }, { strength: 'strong' }])).toBe(100);
    const a = assess('text', 'Your parcel is held, pay the £2 fee now at royalmail-fee.com');
    expect(a.riskScoreLabel).toBe('heuristic_index_not_probability');
    expect(VERDICT_COPY.no_known_threat.short).toMatch(/not proof/i);
    expect(a.engineVersions).toEqual({ policy: POLICY_VERSION, rules: RULESET_VERSION, model: 'none' });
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
    ['royalMailParcel', 'high_risk', ['url.brand_in_domain', 'text.delivery_fee']],
    ['hmrcRefund', 'high_risk', ['url.brand_in_domain', 'text.prize_refund']],
    ['safeAccountCall', 'high_risk', ['text.safe_account', 'text.secrecy']],
    ['hiMum', 'high_risk', ['text.family_impersonation', 'combo.family_money']],
    ['otp', 'high_risk', ['text.otp_request']],
    ['remoteAccess', 'high_risk', ['text.remote_access_install']],
    ['crypto', 'high_risk', ['text.guaranteed_returns', 'text.crypto_payment']],
    ['giftCard', 'high_risk', ['text.gift_card_payment']],
    ['homoglyphPaypal', 'high_risk', ['url.lookalike_homoglyph']],
    ['userinfo', 'high_risk', ['url.userinfo']],
    ['promptInjection', 'high_risk', ['text.prompt_injection']],
  ] as const)('%s → %s', (key, verdict, mustHave) => {
    const a = assess('text', SCAM_FIXTURES[key], { now });
    expect(a.verdict).toBe(verdict);
    const ids = a.findings.map((x) => x.signalId);
    for (const id of mustHave) expect(ids).toContain(id);
    expect(() => AssessmentSchema.parse(a)).not.toThrow();
    expect(a.recommendedActions.length).toBeGreaterThan(0);
    expect(a.limitations.join(' ')).toMatch(/Rule-based checks can miss/);
    expect(a.summary).not.toMatch(/%/);
  });

  it.each(Object.entries(BENIGN_FIXTURES))('benign %s gets no known threat', (_k, text) => {
    const a = assess('text', text, { now });
    expect(a.verdict).toBe('no_known_threat');
    expect(a.confidence).not.toBe('high');
  });

  it('every finding references evidence and source IDs, with time, freshness and rule version', () => {
    const a = assess('text', SCAM_FIXTURES.royalMailParcel, { now });
    const evIds = new Set(a.evidence.map((e) => e.evidenceId));
    const srcIds = new Set(a.sources.map((s) => s.sourceId));
    expect(a.findings.length).toBeGreaterThan(0);
    for (const f of a.findings) {
      expect(f.evidenceIds.every((id) => evIds.has(id))).toBe(true);
      expect(f.sourceIds.every((id) => srcIds.has(id))).toBe(true);
      expect(f.observedAt).toBe(now.toISOString());
      expect(f.freshness).toBe('current');
      expect(f.ruleVersion).toMatch(/^(rules|patterns)@/);
      expect(['impersonation', 'credential_harvesting', 'payment_pressure', 'malware', 'other']).toContain(f.category);
    }
    expect(a.findings.find((f) => f.signalId === 'url.brand_in_domain')!.category).toBe('impersonation');
    expect(a.severity).not.toBe('low');
  });

  it('keeps separate dimensions: risk, confidence, severity, reliability, freshness', () => {
    const a = assess('text', SCAM_FIXTURES.safeAccountCall, { now });
    expect(a.verdict).toBe('high_risk');
    expect(a.severity).toBe('critical');
    expect(['medium', 'high']).toContain(a.confidence);
    expect(a.sourceReliability).toBe('medium');
    expect(a.freshness).toBe('current');
    expect(a.status).toBe('completed');
  });

  it('explains contradictory evidence and lowers confidence', () => {
    const a = assess('text', 'Your Royal Mail parcel fee is unpaid. Pay now at https://www.royalmail.com/pay or royalmail-fee-pay.com', { now });
    expect(a.contradictions.length).toBeGreaterThan(0);
    expect(a.confidence).not.toBe('high');
  });

  it('abstains (unable_to_assess) on unusable input', () => {
    expect(assess('url', 'not a link at all', { now }).verdict).toBe('unable_to_assess');
    expect(assess('phone', 'call me', { now }).status).toBe('unable_to_assess');
  });

  it('states what was and was not checked, and never claims links were opened', () => {
    const a = assess('url', 'https://royalmail-redelivery.com', { now });
    expect(a.checked.join(' ')).toMatch(/link/);
    expect(a.notChecked.join(' ')).toMatch(/did not open/);
    expect(a.limitations.join(' ')).toMatch(/No external reputation service/);
  });

  it('URL input with official domain gives no significant indicators, with caveat', () => {
    const a = assess('url', 'https://www.royalmail.com/track-your-item', { now });
    expect(a.verdict).toBe('no_known_threat');
    expect(a.summary).toMatch(/not proof of safety/);
  });

  it('phone input classifies premium numbers and notes spoofing', () => {
    const a = assess('phone', '09011 234567', { now });
    expect(a.findings.map((e) => e.signalId)).toContain('phone.premium');
    expect(a.limitations.join(' ')).toMatch(/spoofed/);
  });

  it('email content flags brand claims from free mail providers', () => {
    const a = assess('email', 'From: hmrc.refunds@gmail.com\nDear customer, your tax refund is pending. Confirm your details today.', { now });
    expect(a.findings.map((e) => e.signalId)).toContain('email.freemail_brand');
    expect(['suspicious', 'high_risk']).toContain(a.verdict);
  });

  it('very short input is unable_to_assess rather than safe', () => {
    expect(assess('text', 'hello', { now }).verdict).toBe('unable_to_assess');
  });

  it('authoritative provider listing → confirmed_threat; outage → provisional with a limitation; stale listing is not confirmation', () => {
    const a = assess('url', 'https://unknown-shop.example.org', {
      now,
      providersConfigured: ['TestProvider'],
      observations: [
        { provider: 'TestProvider', indicator: 'https://unknown-shop.example.org/', indicatorType: 'url', verdict: 'malicious', retrievedAt: now.toISOString() },
      ],
    });
    expect(a.verdict).toBe('confirmed_threat');
    expect(a.findings[0]!.assertion).toBe('verified');
    expect(a.sources.find((s) => s.sourceId === a.findings[0]!.sourceIds[0])!.name).toBe('TestProvider');
    const b = assess('url', 'https://unknown-shop.example.org', {
      now,
      providersConfigured: ['TestProvider'],
      observations: [{ provider: 'TestProvider', indicator: '*', indicatorType: 'url', verdict: 'unavailable', retrievedAt: now.toISOString() }],
    });
    expect(b.limitations.join(' ')).toMatch(/unavailable from: TestProvider/);
    expect(b.status).toBe('provisional');
    const c = assess('url', 'https://unknown-shop.example.org', {
      now,
      providersConfigured: ['TestProvider'],
      observations: [{ provider: 'TestProvider', indicator: 'x', indicatorType: 'url', verdict: 'malicious', retrievedAt: '2026-01-01T00:00:00Z', expiresAt: '2026-02-01T00:00:00Z' }],
    });
    expect(c.verdict).not.toBe('confirmed_threat');
    expect(c.findings.find((f) => f.signalId === 'provider.malicious')!.freshness).toBe('stale');
  });

  it('demo provider results never count as authoritative', () => {
    const a = assess('url', 'https://phish.test/login', {
      now,
      observations: [{ provider: 'Demo', indicator: 'phish.test', indicatorType: 'domain', verdict: 'malicious', retrievedAt: now.toISOString(), isDemo: true }],
    });
    const f = a.findings.find((e) => e.signalId.startsWith('provider.'))!;
    expect(f.title).toMatch(/demo data/);
    expect(f.reliability).toBe('low');
    expect(f.assertion).toBe('allegation');
    expect(a.verdict).not.toBe('confirmed_threat');
  });

  it('defangs indicators in output', () => {
    const a = assess('text', SCAM_FIXTURES.royalMailParcel, { now });
    expect(a.indicators.urls[0]).toMatch(/^hxxps:\/\/royalmail-redelivery-fee\[\.\]com/);
  });
});
