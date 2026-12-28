import { VERDICT_COPY } from './engine';
import type { Assessment, Finding, InputType } from './schemas';

/**
 * Case Docket: the shareable "digital card" for every scan result (web and
 * mobile). Calm wording, a verdict BAND (never a percentage or score), key
 * evidence with source + freshness, what was and was not checked, next steps.
 * Pure and dependency-free so the same docket renders on web, mobile, in
 * Markdown and as print-friendly HTML (save as PDF from the print dialog).
 */
export interface DocketEvidence { title: string; detail: string; source: string; observed: string; freshness: string; status: string }
export interface CaseDocket {
  reference: string;
  checkId: string;
  issuedAt: string;
  inputType: InputType;
  inputLabel: string;
  preview: string | null;
  band: { verdict: Assessment['verdict']; label: string; description: string; tone: 'danger' | 'warning' | 'neutral' | 'calm' };
  status: Assessment['status'];
  statusNote: string | null;
  summary: string;
  evidence: DocketEvidence[];
  moreEvidence: number;
  checked: string[];
  notChecked: string[];
  limitations: string[];
  nextSteps: { title: string; description: string; link: string | null; phone: string | null }[];
  engine: string;
  disclaimer: string;
}

export const INPUT_LABEL: Record<InputType, string> = { text: 'Message', url: 'Link', phone: 'Phone number', email: 'Email', image: 'Screenshot / QR code' };
const ASSERTION: Record<Finding['assertion'], string> = { observation: 'Observed', inference: 'Inferred', allegation: 'Unverified report', verified: 'Verified by source' };
const FRESHNESS: Record<Finding['freshness'], string> = { current: 'Current', ageing: 'Ageing', stale: 'Stale' };
const STRENGTH_ORDER = { strong: 0, meaningful: 1, weak: 2, context: 3 } as const;

/** Stable, human-friendly reference: VD-YYYYMMDD-XXXXXX (derived from the assessment id, no PII). */
export function docketReference(assessmentId: string, issuedAt: string): string {
  let h = 2166136261;
  for (const ch of assessmentId) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  const alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // no 0/O/1/I
  let code = '';
  for (let i = 0; i < 6; i++) { code += alphabet[h % 32]; h = Math.floor(h / 32) || (h ^ 0x9e3779b9) >>> 0; }
  return `VD-${issuedAt.slice(0, 10).replace(/-/g, '')}-${code}`;
}

export function buildDocket(a: Assessment, meta: { checkId: string; inputType: InputType; createdAt?: string; preview?: string | null }): CaseDocket {
  const issuedAt = meta.createdAt ?? a.assessedAt;
  const src = new Map(a.sources.map((s) => [s.sourceId, s.name]));
  const findings = [...a.findings].filter((f) => f.strength !== 'context').sort((x, y) => STRENGTH_ORDER[x.strength] - STRENGTH_ORDER[y.strength]);
  const copy = VERDICT_COPY[a.verdict];
  return {
    reference: docketReference(a.assessmentId, issuedAt),
    checkId: meta.checkId,
    issuedAt,
    inputType: meta.inputType,
    inputLabel: INPUT_LABEL[meta.inputType],
    preview: meta.preview ? meta.preview.slice(0, 280) : null,
    band: { verdict: a.verdict, label: copy.title, description: copy.short, tone: copy.tone },
    status: a.status,
    statusNote: a.status === 'provisional' ? 'Provisional: some checks were still running or unavailable when this docket was issued.' : a.status === 'unable_to_assess' ? 'No verdict: there was not enough usable information.' : null,
    summary: a.summary,
    evidence: findings.slice(0, 6).map((f) => ({ title: f.title, detail: f.description, source: f.sourceIds.map((id) => src.get(id) ?? id).join(', '), observed: f.observedAt, freshness: FRESHNESS[f.freshness], status: ASSERTION[f.assertion] })),
    moreEvidence: Math.max(0, findings.length - 6),
    checked: a.checked,
    notChecked: a.notChecked,
    limitations: a.limitations,
    nextSteps: [...a.recommendedActions].sort((x, y) => x.priority - y.priority).slice(0, 5).map((r) => ({ title: r.title, description: r.description, link: r.officialUrl ?? null, phone: r.phone ?? null })),
    engine: `policy ${a.engineVersions.policy} · rules ${a.engineVersions.rules}`,
    disclaimer: 'VERITY gives an evidence-based assessment, not a guarantee. "No known threat" does not mean safe. Never use links or numbers from a suspicious message to check it.',
  };
}

const fmt = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('en-GB', { timeZone: 'Europe/London', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' });
};
const md = (s: string) => s.replace(/([\\`*_[\]<>|#])/g, '\\$1');

export function docketToMarkdown(d: CaseDocket): string {
  const lines = [
    `# VERITY Case Docket ${d.reference}`,
    '',
    `**Result:** ${md(d.band.label)} — ${md(d.band.description)}`,
    d.statusNote ? `\n> ${md(d.statusNote)}` : '',
    '',
    `| | |`,
    `|---|---|`,
    `| Reference | ${d.reference} |`,
    `| Issued | ${fmt(d.issuedAt)} |`,
    `| What was checked | ${d.inputLabel} |`,
    d.preview ? `| Preview (redacted) | ${md(d.preview).replace(/\n/g, ' ')} |` : '',
    '',
    `## Summary`,
    md(d.summary),
    '',
    `## Key evidence`,
    ...(d.evidence.length ? d.evidence.map((e) => `- **${md(e.title)}** — ${md(e.detail)}  \n  Source: ${md(e.source)} · ${e.status} · observed ${fmt(e.observed)} · freshness ${e.freshness}`) : ['- No warning signs were found in what was shared.']),
    d.moreEvidence ? `- …and ${d.moreEvidence} more in the full result.` : '',
    '',
    `## What we checked`,
    ...d.checked.map((c) => `- ${md(c)}`),
    '',
    `## What we did not check`,
    ...(d.notChecked.length ? d.notChecked.map((c) => `- ${md(c)}`) : ['- Nothing further to note.']),
    ...(d.limitations.length ? ['', '## Limitations', ...d.limitations.map((c) => `- ${md(c)}`)] : []),
    '',
    `## Recommended next steps`,
    ...d.nextSteps.map((s, i) => `${i + 1}. **${md(s.title)}** — ${md(s.description)}${s.phone ? ` Call ${s.phone}.` : ''}${s.link ? ` <${s.link}>` : ''}`),
    '',
    `---`,
    `${md(d.disclaimer)}`,
    `Engine: ${d.engine}. Check ID: ${d.checkId}.`,
    '',
  ];
  return lines.filter((l, i, arr) => !(l === '' && arr[i - 1] === '')).join('\n');
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const TONE: Record<CaseDocket['band']['tone'], { bg: string; fg: string; border: string }> = {
  danger: { bg: '#fdf2f2', fg: '#8a1c1c', border: '#e8b4b4' },
  warning: { bg: '#fdf8ec', fg: '#6b4a0b', border: '#e9d29a' },
  neutral: { bg: '#f3f5f8', fg: '#2c3a4f', border: '#c9d2de' },
  calm: { bg: '#eef7f2', fg: '#1d5a3a', border: '#b4d8c3' },
};

/** Standalone, print-friendly HTML (no scripts, no external assets). Open and "Save as PDF". */
export function docketToHtml(d: CaseDocket): string {
  const t = TONE[d.band.tone];
  const li = (xs: string[]) => xs.map((x) => `<li>${esc(x)}</li>`).join('');
  return `<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>VERITY Case Docket ${esc(d.reference)}</title>
<style>
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1b2430;margin:0;padding:24px;background:#fff}
.docket{max-width:720px;margin:0 auto;border:1px solid #c9d2de;border-radius:14px;padding:24px}
header{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;border-bottom:1px dashed #c9d2de;padding-bottom:12px;margin-bottom:16px}
.ref{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px}
.band{border:1px solid ${t.border};background:${t.bg};color:${t.fg};border-radius:10px;padding:12px 14px;margin:12px 0}
.band strong{font-size:18px;display:block}
h1{font-size:20px;margin:0}h2{font-size:15px;margin:18px 0 6px;text-transform:uppercase;letter-spacing:.04em;color:#4a5668}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 12px;margin:0}dt{color:#4a5668}dd{margin:0;overflow-wrap:anywhere}
ul,ol{margin:0;padding-left:20px}li{margin:4px 0}.meta{color:#4a5668;font-size:13px}
footer{margin-top:18px;border-top:1px dashed #c9d2de;padding-top:10px;color:#4a5668;font-size:12px}
@media print{body{padding:0}.docket{border:none}a{color:inherit}}
</style></head><body>
<main class="docket" aria-labelledby="docket-title">
<header><div><h1 id="docket-title">VERITY Case Docket</h1><div class="meta">Issued ${esc(fmt(d.issuedAt))}</div></div><div class="ref" aria-label="Docket reference">${esc(d.reference)}</div></header>
<dl><dt>What was checked</dt><dd>${esc(d.inputLabel)}</dd>${d.preview ? `<dt>Preview (redacted)</dt><dd>${esc(d.preview)}</dd>` : ''}</dl>
<section class="band" aria-label="Result"><strong>${esc(d.band.label)}</strong>${esc(d.band.description)}${d.statusNote ? `<div class="meta">${esc(d.statusNote)}</div>` : ''}</section>
<p>${esc(d.summary)}</p>
<h2>Key evidence</h2>${d.evidence.length ? `<ul>${d.evidence.map((e) => `<li><strong>${esc(e.title)}</strong> — ${esc(e.detail)}<div class="meta">Source: ${esc(e.source)} · ${esc(e.status)} · observed ${esc(fmt(e.observed))} · freshness ${esc(e.freshness)}</div></li>`).join('')}</ul>` : '<p>No warning signs were found in what was shared.</p>'}${d.moreEvidence ? `<p class="meta">…and ${d.moreEvidence} more in the full result.</p>` : ''}
<h2>What we checked</h2><ul>${li(d.checked)}</ul>
<h2>What we did not check</h2>${d.notChecked.length ? `<ul>${li(d.notChecked)}</ul>` : '<p class="meta">Nothing further to note.</p>'}
${d.limitations.length ? `<h2>Limitations</h2><ul>${li(d.limitations)}</ul>` : ''}
<h2>Recommended next steps</h2><ol>${d.nextSteps.map((s) => `<li><strong>${esc(s.title)}</strong> — ${esc(s.description)}${s.phone ? ` Call ${esc(s.phone)}.` : ''}${s.link ? ` <a href="${esc(s.link)}">${esc(s.link)}</a>` : ''}</li>`).join('')}</ol>
<footer>${esc(d.disclaimer)}<br>Engine: ${esc(d.engine)} · Check ID: ${esc(d.checkId)}</footer>
</main></body></html>`;
}
