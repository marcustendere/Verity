'use client';

import Link from 'next/link';
import { VERDICT_COPY, VERDICT_SCALE, type Assessment, type Finding, type RecommendedAction } from '@verity/core';
import { verdictTone } from '@verity/ui';
import { formatDate } from '@/lib/client';
import { ExternalLink } from './ui';

const CATEGORY_LABEL: Record<Finding['category'], string> = {
  impersonation: 'Impersonation',
  credential_harvesting: 'Credential theft',
  payment_pressure: 'Payment pressure',
  malware: 'Harmful software',
  other: 'Other',
};
const ASSERTION_LABEL: Record<Finding['assertion'], string> = {
  observation: 'Observed',
  inference: 'Inferred',
  allegation: 'Unverified report',
  verified: 'Verified by source',
};
const STRENGTH_LABEL = { strong: 'Strong signal', meaningful: 'Warning sign', weak: 'Weak signal', context: 'Context' } as const;

export function VerdictCard({ a, offline }: { a: Assessment; offline?: boolean }) {
  const tone = verdictTone[a.verdict];
  const copy = VERDICT_COPY[a.verdict];
  return (
    <section className="verdict" style={{ background: tone.bg, color: tone.fg, borderColor: tone.border }} aria-labelledby="verdict-title">
      <p className="small" style={{ margin: 0, fontWeight: 600 }}>
        {a.status === 'provisional' ? 'Provisional result' : a.status === 'unable_to_assess' ? 'No verdict' : 'Result'}
        {offline ? ' · checked on this device (offline)' : ''}
      </p>
      <h2 id="verdict-title" className="verdict-title" style={{ color: tone.fg }}>
        <span className="verdict-icon" aria-hidden>{tone.icon}</span>
        {copy.title}
      </h2>
      <p style={{ margin: 0 }}>{a.summary}</p>
      {a.verdict !== 'unable_to_assess' && (
        <div className="band-scale" aria-label="Verdict scale">
          {[...VERDICT_SCALE].reverse().map((v) => (
            <span key={v} aria-current={v === a.verdict ? 'true' : undefined}>
              {VERDICT_COPY[v].title}
            </span>
          ))}
        </div>
      )}
      <dl className="row small" style={{ marginTop: 12, gap: 16 }}>
        <div><dt className="visually-hidden">Confidence</dt><dd style={{ margin: 0 }}>Confidence: <strong>{a.confidence}</strong></dd></div>
        <div><dt className="visually-hidden">Potential impact</dt><dd style={{ margin: 0 }}>Potential impact: <strong>{a.severity}</strong></dd></div>
        <div><dt className="visually-hidden">Evidence freshness</dt><dd style={{ margin: 0 }}>Evidence: <strong>{a.freshness}</strong></dd></div>
      </dl>
    </section>
  );
}

export function FindingsList({ a }: { a: Assessment }) {
  const main = a.findings.filter((f) => f.strength !== 'context');
  const context = a.findings.filter((f) => f.strength === 'context');
  const ev = new Map(a.evidence.map((e) => [e.evidenceId, e]));
  const src = new Map(a.sources.map((s) => [s.sourceId, s]));
  const show = main.slice(0, 4);
  const more = main.slice(4);
  const item = (f: Finding) => (
    <li key={f.findingId}>
      <div className="row" style={{ gap: 8 }}>
        <span className={`badge badge-${f.strength}`}>{STRENGTH_LABEL[f.strength]}</span>
        <strong>{f.title}</strong>
      </div>
      <p style={{ margin: '6px 0' }}>{f.description}</p>
      <details>
        <summary className="small">Why this matters · source & evidence</summary>
        <ul className="small muted" style={{ marginTop: 6 }}>
          <li>Category: {CATEGORY_LABEL[f.category]} · {ASSERTION_LABEL[f.assertion]}</li>
          <li>Source: {f.sourceIds.map((id) => src.get(id)?.name ?? id).join(', ')} · reliability {f.reliability}</li>
          <li>Observed: {formatDate(f.observedAt)} · freshness {f.freshness}{f.expiresAt ? ` · valid until ${formatDate(f.expiresAt)}` : ''}</li>
          <li>Rule version: {f.ruleVersion}</li>
          {f.evidenceIds.map((id) => (
            <li key={id}>
              Evidence {id}: <span className="indicator">{ev.get(id)?.value ?? '—'}</span>
            </li>
          ))}
        </ul>
      </details>
    </li>
  );
  return (
    <section className="card" aria-labelledby="findings-title">
      <h2 id="findings-title">What we found</h2>
      {main.length === 0 ? <p className="muted">No warning signs were found in what you shared.</p> : <ul className="evidence-list">{show.map(item)}</ul>}
      {more.length > 0 && (
        <details>
          <summary>Show {more.length} more finding{more.length > 1 ? 's' : ''}</summary>
          <ul className="evidence-list">{more.map(item)}</ul>
        </details>
      )}
      {context.length > 0 && (
        <details style={{ marginTop: 8 }}>
          <summary>Reassuring or neutral context ({context.length})</summary>
          <ul className="evidence-list">{context.map(item)}</ul>
        </details>
      )}
      {a.contradictions.length > 0 && (
        <div className="alert alert-warning" style={{ marginTop: 12 }}>
          <strong>Mixed signals.</strong> {a.contradictions.join(' ')}
        </div>
      )}
    </section>
  );
}

export function ActionList({ actions, title = 'What to do next' }: { actions: RecommendedAction[]; title?: string }) {
  return (
    <section className="card" aria-labelledby="actions-title">
      <h2 id="actions-title">{title}</h2>
      <ol className="actions-list">
        {actions.map((x) => (
          <li key={x.title} className={x.priority === 1 ? 'priority-now' : undefined}>
            <strong>{x.title}</strong>
            <p style={{ margin: '4px 0' }}>{x.description}</p>
            <div className="row small">
              {x.phone && <span>Call <a href={`tel:${x.phone.replace(/\s/g, '')}`} className="kbd-number">{x.phone}</a></span>}
              {x.officialUrl && <ExternalLink href={x.officialUrl}>Official guidance</ExternalLink>}
              {x.internalHref && <Link href={x.internalHref}>Open in VERITY →</Link>}
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function TransparencyPanel({ a }: { a: Assessment }) {
  return (
    <section className="card" aria-labelledby="transparency-title">
      <h2 id="transparency-title">What was checked — and what wasn&apos;t</h2>
      <div className="grid grid-2">
        <div>
          <h3>Checked</h3>
          <ul>{a.checked.map((c) => <li key={c}>{c}</li>)}</ul>
          {a.patterns.length > 0 && (
            <>
              <h3>Similar patterns</h3>
              <ul>{a.patterns.map((p) => <li key={p.patternId + p.method}>{p.explanation}</li>)}</ul>
            </>
          )}
        </div>
        <div>
          <h3>Not checked</h3>
          <ul>{a.notChecked.map((c) => <li key={c}>{c}</li>)}</ul>
          <h3>Limitations</h3>
          <ul>{a.limitations.map((c) => <li key={c}>{c}</li>)}</ul>
        </div>
      </div>
      <details>
        <summary className="small">Technical details</summary>
        <ul className="small muted">
          <li>Heuristic risk index: {a.riskScore}/100 — used for sorting only; <strong>not</strong> a probability of fraud.</li>
          <li>Engine: policy {a.engineVersions.policy}, rules {a.engineVersions.rules}, model {a.engineVersions.model}. Explanation: {a.explanationSource}.</li>
          <li>Sources: {a.sources.map((s) => `${s.name} (${s.reliability}${s.authoritative ? ', authoritative' : ''})`).join('; ')}</li>
          {a.indicators.urls.length > 0 && <li>Links (defanged): {a.indicators.urls.map((u) => <span key={u} className="indicator" style={{ marginRight: 4 }}>{u}</span>)}</li>}
          {a.indicators.phones.length > 0 && <li>Phone numbers: {a.indicators.phones.join(', ')}</li>}
          <li>Assessed {formatDate(a.assessedAt)} · ID {a.assessmentId}</li>
        </ul>
      </details>
    </section>
  );
}

export function AssessmentView({ a, offline }: { a: Assessment; offline?: boolean }) {
  return (
    <div className="stack">
      <VerdictCard a={a} offline={offline} />
      <ActionList actions={a.recommendedActions} />
      <FindingsList a={a} />
      <TransparencyPanel a={a} />
    </div>
  );
}

export function VerdictBadge({ verdict }: { verdict: Assessment['verdict'] }) {
  const t = verdictTone[verdict];
  return (
    <span className="badge" style={{ background: t.bg, color: t.fg, borderColor: t.border }}>
      {VERDICT_COPY[verdict].title}
    </span>
  );
}
