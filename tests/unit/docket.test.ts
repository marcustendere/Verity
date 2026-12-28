import { describe, expect, it } from 'vitest';
import { assess, buildDocket, docketReference, docketToHtml, docketToMarkdown } from '@verity/core';

const NOW = new Date('2026-12-28T01:00:00.000Z');
const msg = 'Royal Mail: Your parcel is on hold due to an unpaid fee of £1.45. Pay within 24 hours: https://royalmail-redelivery-fee.com/pay';

describe('Case Docket', () => {
  const a = assess('text', msg, { now: NOW });
  const d = buildDocket(a, { checkId: 'chk-1', inputType: 'text', preview: 'Royal Mail: Your parcel is on hold…' });

  it('has a stable reference, timestamp, input type and verdict band', () => {
    expect(d.reference).toMatch(/^VD-20261228-[2-9A-HJ-NP-Z]{6}$/);
    expect(docketReference(a.assessmentId, d.issuedAt)).toBe(d.reference);
    expect(d.issuedAt).toBe(a.assessedAt);
    expect(d.inputLabel).toBe('Message');
    expect(d.band).toMatchObject({ verdict: 'high_risk', label: 'High-risk indicators', tone: 'danger' });
  });
  it('lists key evidence with source, status and freshness, plus checked / not checked and next steps', () => {
    expect(d.evidence.length).toBeGreaterThan(0);
    for (const e of d.evidence) {
      expect(e.source.length).toBeGreaterThan(0);
      expect(['Current', 'Ageing', 'Stale']).toContain(e.freshness);
      expect(['Observed', 'Inferred', 'Unverified report', 'Verified by source']).toContain(e.status);
    }
    expect(d.evidence.some((e) => /Royal Mail/.test(e.title))).toBe(true);
    expect(d.checked.length).toBeGreaterThan(0);
    expect(d.notChecked.length).toBeGreaterThan(0);
    expect(d.nextSteps.length).toBeGreaterThan(0);
  });
  it('never shows percentages or the numeric risk index', () => {
    const md = docketToMarkdown(d);
    const html = docketToHtml(d);
    for (const out of [md, html]) {
      expect(out).not.toMatch(/\d+\s?%/);
      expect(out).not.toContain(`${a.riskScore}/100`);
      expect(out).not.toMatch(/risk score|probability of/i);
    }
  });
  it('exports Markdown and standalone, script-free, print-friendly HTML with escaping', () => {
    const evil = buildDocket({ ...a, summary: '<script>alert(1)</script> **bold**' }, { checkId: 'x', inputType: 'url', preview: '<img src=x onerror=alert(1)>' });
    const html = docketToHtml(evil);
    expect(html).toMatch(/^<!doctype html>/);
    expect(html).toContain('@media print');
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<img/i);
    expect(html).toContain('&lt;script&gt;');
    expect(html).toContain('lang="en-GB"');
    expect(html).toContain('aria-labelledby="docket-title"');
    const md = docketToMarkdown(evil);
    expect(md).toContain('# VERITY Case Docket');
    expect(md).toContain('\\<script\\>');
    expect(md).toContain('\\*\\*bold\\*\\*');
  });
  it('marks provisional results', () => {
    const p = buildDocket({ ...a, status: 'provisional' }, { checkId: 'x', inputType: 'text' });
    expect(p.statusNote).toMatch(/^Provisional/);
    expect(docketToMarkdown(p)).toContain('Provisional');
  });
  it('a no-known-threat docket stays calm and says it is not proof of safety', () => {
    const calmA = assess('url', 'https://www.gov.uk/', { now: NOW });
    expect(calmA.verdict).toBe('no_known_threat');
    const calm = buildDocket(calmA, { checkId: 'x', inputType: 'url' });
    expect(calm.band.tone).toBe('calm');
    expect(calm.band.description).toMatch(/not proof that it is safe/);
    expect(calm.disclaimer).toMatch(/does not mean safe/);
  });
});
