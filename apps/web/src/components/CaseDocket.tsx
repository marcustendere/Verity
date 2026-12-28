'use client';

import Link from 'next/link';
import { useState } from 'react';
import { buildDocket, docketToHtml, docketToMarkdown, type Assessment, type InputType } from '@verity/core';
import { verdictTone } from '@verity/ui';
import { formatDate } from '@/lib/client';

/**
 * Case Docket: the digital card every scan result renders as. Calm styling,
 * a verdict band (no percentages), key evidence with source + freshness,
 * what was and wasn't checked, next steps, and actions.
 * Exports are generated on the device from the same pure builder as mobile.
 */
export function CaseDocketCard({ a, checkId, inputType, createdAt, preview, onSaveToCase, savingToCase, offline }: {
  a: Assessment;
  checkId: string;
  inputType: InputType;
  createdAt?: string;
  preview?: string | null;
  onSaveToCase?: () => void;
  savingToCase?: boolean;
  offline?: boolean;
}) {
  const d = buildDocket(a, { checkId, inputType, createdAt, preview });
  const tone = verdictTone[a.verdict];
  const [note, setNote] = useState<string | null>(null);

  function download(name: string, type: string, body: string) {
    const url = URL.createObjectURL(new Blob([body], { type }));
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  function printPdf() {
    const w = window.open('', '_blank', 'noopener=no');
    if (!w) { download(`${d.reference}.html`, 'text/html', docketToHtml(d)); setNote('Pop-ups are blocked, so the docket was downloaded. Open it and choose Print → Save as PDF.'); return; }
    w.document.open();
    w.document.write(docketToHtml(d));
    w.document.close();
    w.focus();
    setTimeout(() => w.print(), 250);
  }
  async function share() {
    const text = docketToMarkdown(d);
    try {
      if (navigator.share) await navigator.share({ title: `VERITY Case Docket ${d.reference}`, text });
      else { await navigator.clipboard.writeText(text); setNote('Docket copied. Paste it into a message or email.'); }
    } catch { /* user cancelled */ }
  }

  return (
    <article className="docket" aria-labelledby="docket-title" data-testid="case-docket">
      <header className="docket-head">
        <div>
          <p className="docket-kicker">Case Docket{offline ? ' · checked on this device (offline)' : ''}</p>
          <h2 id="docket-title" className="docket-title">{d.band.label}</h2>
        </div>
        <dl className="docket-meta">
          <div><dt>Reference</dt><dd className="docket-ref">{d.reference}</dd></div>
          <div><dt>Issued</dt><dd><time dateTime={d.issuedAt}>{formatDate(d.issuedAt)}</time></dd></div>
          <div><dt>Checked</dt><dd>{d.inputLabel}</dd></div>
        </dl>
      </header>

      <section className="docket-band" style={{ background: tone.bg, color: tone.fg, borderColor: tone.border }} aria-label="Result band">
        <span aria-hidden className="verdict-icon">{tone.icon}</span>
        <span>{d.band.description}</span>
      </section>
      {d.statusNote && <p className="small docket-status" role="status">{d.statusNote}</p>}
      <p className="docket-summary">{d.summary}</p>

      <section aria-labelledby="docket-evidence">
        <h3 id="docket-evidence" className="docket-h">Key evidence</h3>
        {d.evidence.length === 0 ? <p className="small muted">No warning signs were found in what you shared.</p> : (
          <ul className="docket-evidence">
            {d.evidence.map((e) => (
              <li key={e.title + e.observed}>
                <strong>{e.title}</strong>
                <span className="small muted docket-src">{e.source} · {e.status} · {e.freshness.toLowerCase()} · <time dateTime={e.observed}>{formatDate(e.observed)}</time></span>
              </li>
            ))}
          </ul>
        )}
        {d.moreEvidence > 0 && <p className="small muted">…and {d.moreEvidence} more below.</p>}
      </section>

      <div className="docket-cols">
        <section aria-labelledby="docket-checked">
          <h3 id="docket-checked" className="docket-h">What we checked</h3>
          <ul className="small">{d.checked.map((c) => <li key={c}>{c}</li>)}</ul>
        </section>
        <section aria-labelledby="docket-notchecked">
          <h3 id="docket-notchecked" className="docket-h">What we didn&apos;t check</h3>
          {d.notChecked.length ? <ul className="small">{d.notChecked.map((c) => <li key={c}>{c}</li>)}</ul> : <p className="small muted">Nothing further to note.</p>}
        </section>
      </div>

      <section aria-labelledby="docket-next">
        <h3 id="docket-next" className="docket-h">Recommended next steps</h3>
        <ol className="small docket-steps">{d.nextSteps.map((s) => <li key={s.title}><strong>{s.title}</strong> — {s.description}{s.phone ? ` Call ${s.phone}.` : ''}</li>)}</ol>
      </section>

      <div className="docket-actions" role="group" aria-label="Docket actions">
        {onSaveToCase && <button type="button" className="btn btn-secondary btn-sm" onClick={onSaveToCase} disabled={savingToCase}>{savingToCase ? 'Saving…' : 'Save to case'}</button>}
        <button type="button" className="btn btn-secondary btn-sm" onClick={printPdf}>Print / save as PDF</button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => download(`${d.reference}.md`, 'text/markdown', docketToMarkdown(d))}>Download Markdown</button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={share}>Share</button>
        <Link href={`/caseworker?check=${encodeURIComponent(checkId)}`} className="btn btn-primary btn-sm">Start Caseworker</Link>
      </div>
      {note && <p className="small muted" role="status">{note}</p>}
      <p className="small muted docket-foot">{d.disclaimer}</p>
    </article>
  );
}
