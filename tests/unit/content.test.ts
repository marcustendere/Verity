import { describe, expect, it } from 'vitest';
import { allResources, DEMO_ADVISORIES, LEARN_ARTICLES, OFFICIAL_ADVISORIES, radarAdvisories, RESCUE_GUIDES, resource } from '@verity/core';
import { colors, contrastRatio, cssVariables, verdictTone } from '@verity/ui';

const OFFICIAL_HOSTS = [
  'reportfraud.police.uk', 'scotland.police.uk', 'stopscamsuk.org.uk', 'ncsc.gov.uk', 'psr.org.uk', 'financial-ombudsman.org.uk',
  'moneyhelper.org.uk', 'fca.org.uk', 'cifas.org.uk', 'victimsupport.org.uk', 'citizensadvice.org.uk',
];

describe('official resources', () => {
  it('every resource is https on an allow-listed official host and has a verification date', () => {
    for (const r of allResources()) {
      const u = new URL(r.url);
      expect(u.protocol).toBe('https:');
      expect(OFFICIAL_HOSTS.some((h) => u.hostname === h || u.hostname.endsWith(`.${h}`))).toBe(true);
      expect(r.verifiedOn).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });
  it('key UK numbers match the verified values', () => {
    expect(resource('reportFraud').phone).toBe('0300 123 2040');
    expect(resource('stopScams159').phone).toBe('159');
    expect(resource('ncscReportText').phone).toBe('7726');
    expect(resource('ncscReportEmail').email).toBe('report@phishing.gov.uk');
    expect(resource('policeScotland').phone).toBe('101');
  });
  it('rescue guides and learning articles reference known resources', () => {
    expect(RESCUE_GUIDES.map((g) => g.slug)).toEqual(['bank-transfer', 'card', 'crypto', 'account-takeover', 'identity']);
    for (const g of RESCUE_GUIDES) for (const s of g.sources) expect(resource(s)).toBeTruthy();
    for (const a of LEARN_ARTICLES) for (const s of a.sources) expect(resource(s)).toBeTruthy();
    for (const a of LEARN_ARTICLES) expect(a.example).toMatch(/Illustrative|Caseworker/);
  });
});

describe('Scam Radar provenance', () => {
  it('demo advisories are labelled and excluded unless requested', () => {
    for (const d of DEMO_ADVISORIES) {
      expect(d.isDemo).toBe(true);
      expect(d.sourceQuality).toBe('demo');
      expect(d.title.startsWith('DEMO')).toBe(true);
    }
    expect(radarAdvisories({ includeDemo: false }).some((a) => a.isDemo)).toBe(false);
    expect(radarAdvisories({ includeDemo: true }).some((a) => a.isDemo)).toBe(true);
  });
  it('official advisories have a source URL and retrieval date', () => {
    for (const a of OFFICIAL_ADVISORIES) {
      expect(a.sourceUrl).toMatch(/^https:\/\//);
      expect(a.retrievedAt).toBeTruthy();
      expect(a.isDemo).toBe(false);
    }
  });
  it('filters by channel and expires old advisories', () => {
    expect(radarAdvisories({ includeDemo: true, channel: 'sms' }).every((a) => a.channel === 'sms' || a.channel === 'any')).toBe(true);
    const later = radarAdvisories({ includeDemo: true, now: new Date('2030-01-01') });
    expect(later.find((a) => a.id === 'demo-parcel-fee')?.status).toBe('expired');
  });
});

describe('design tokens', () => {
  it('verdict tones and body text meet WCAG AA (4.5:1)', () => {
    for (const t of Object.values(verdictTone)) expect(contrastRatio(t.fg, t.bg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(colors.ink, colors.sand50)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(colors.slate600, colors.white)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(colors.white, colors.teal700)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(colors.white, colors.navy800)).toBeGreaterThanOrEqual(4.5);
  });
  it('emits CSS variables', () => {
    expect(cssVariables()).toContain('--c-teal700: #0B6B66;');
  });
});
