'use client';

import Link from 'next/link';
import { Suspense, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { SCENARIO_LABELS, type ActionPlan, type Question, type Scenario } from '@verity/core';
import { ErrorState, ExternalLink, PageHead, Skeleton } from '@/components/ui';
import { api } from '@/lib/client';

const PRIORITY: Record<string, string> = { now: 'Do this now', today: 'Today', this_week: 'This week' };
const INCIDENT_TYPE: Record<Scenario, string> = { suspicious_message: 'phishing_message', think_scammed: 'other', sent_money: 'bank_transfer_fraud', account_hacked: 'account_takeover' };

function CaseworkerInner() {
  const params = useSearchParams();
  const router = useRouter();
  const incidentId = params.get('incident') ?? undefined;
  const checkId = params.get('check') ?? undefined;
  const [scenario, setScenario] = useState<Scenario | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [question, setQuestion] = useState<Question | null>(null);
  const [progress, setProgress] = useState({ answered: 0, total: 1 });
  const [selected, setSelected] = useState<string[]>([]);
  const [plan, setPlan] = useState<ActionPlan | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<string | null>(null);

  async function start(s: Scenario) {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ sessionId: string; nextQuestion: Question; progress: { answered: number; total: number } }>('/api/caseworker/session', { method: 'POST', json: { scenario: s, incidentId, initialCheckId: checkId } });
      setScenario(s);
      setSessionId(r.sessionId);
      setQuestion(r.nextQuestion);
      setProgress(r.progress);
      setSelected([]);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    if (!question || !sessionId || selected.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ nextQuestion?: Question; actionPlan?: ActionPlan; progress: { answered: number; total: number }; completed: boolean }>('/api/caseworker/answer', {
        method: 'POST',
        json: { sessionId, answer: { questionId: question.id, value: question.kind === 'single' ? selected[0] : selected } },
      });
      setProgress(r.progress);
      setSelected([]);
      if (r.completed) {
        setPlan(r.actionPlan!);
        setQuestion(null);
      } else setQuestion(r.nextQuestion!);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  async function saveToIncident() {
    if (!plan || !scenario || saved) return;
    setBusy(true);
    try {
      // When the session was started from an incident, the server already recorded a single
      // 'caseworker_plan' event on completion, so posting a note here would duplicate it.
      if (incidentId) {
        setSaved(incidentId);
        return;
      }
      let id = incidentId;
      if (!id) {
        const r = await api<{ incident: { id: string } }>('/api/v1/incidents', { method: 'POST', json: { title: SCENARIO_LABELS[scenario].title, incidentType: INCIDENT_TYPE[scenario], summary: plan.headline, severity: plan.exposure.includes('money_lost') ? 'high' : 'medium', fromCheckId: checkId && !checkId.startsWith('ephemeral-') && !checkId.startsWith('local-') ? checkId : undefined } });
        id = r.incident.id;
      }
      const text = [plan.headline, ...plan.steps.map((s, i) => `${i + 1}. [${PRIORITY[s.priority]}] ${s.title}`)].join('\n').slice(0, 4900);
      await api(`/api/incidents/${id}/events`, { method: 'POST', json: { eventType: 'note', text: `Caseworker plan:\n${text}` } });
      setSaved(id);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  const pct = Math.round((progress.answered / Math.max(1, progress.total)) * 100);

  return (
    <div className="stack">
      <PageHead title="Scam Caseworker">We&apos;ll ask what actually happened, then give you a prioritised plan. Nothing is sent to anyone.</PageHead>
      {error ? <ErrorState error={error} /> : null}
      {!scenario && (
        <section className="grid grid-2" aria-label="What happened?">
          {(Object.keys(SCENARIO_LABELS) as Scenario[]).map((s) => (
            <button key={s} type="button" className="card" style={{ textAlign: 'left', cursor: 'pointer', font: 'inherit' }} onClick={() => start(s)} disabled={busy}>
              <h2>{SCENARIO_LABELS[s].title}</h2>
              <p className="muted" style={{ margin: 0 }}>{SCENARIO_LABELS[s].description}</p>
            </button>
          ))}
        </section>
      )}
      {scenario && question && (
        <section className="card stack" aria-labelledby="q-title">
          <div>
            <p className="small muted">Question {progress.answered + 1} of about {progress.total}</p>
            <div className="progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Progress"><span style={{ width: `${pct}%` }} /></div>
          </div>
          <fieldset style={{ border: 0, padding: 0, margin: 0 }} className="stack-sm">
            <legend id="q-title"><h2 style={{ marginBottom: 4 }}>{question.prompt}</h2></legend>
            {question.help && <p className="hint">{question.help}</p>}
            {question.options.map((o) => (
              <label key={o.value} className="check-row">
                <input
                  type={question.kind === 'single' ? 'radio' : 'checkbox'}
                  name={question.id}
                  value={o.value}
                  checked={selected.includes(o.value)}
                  onChange={(e) => {
                    if (question.kind === 'single') setSelected([o.value]);
                    else if (o.value === 'none') setSelected(e.target.checked ? ['none'] : []);
                    else setSelected((prev) => (e.target.checked ? [...prev.filter((x) => x !== 'none'), o.value] : prev.filter((x) => x !== o.value)));
                  }}
                />
                <span>{o.label}</span>
              </label>
            ))}
          </fieldset>
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={submit} disabled={busy || selected.length === 0}>{busy ? 'Saving…' : 'Next'}</button>
            <button type="button" className="btn btn-ghost" onClick={() => { setScenario(null); setQuestion(null); setPlan(null); }}>Start again</button>
          </div>
        </section>
      )}
      {busy && !question && !plan && scenario && <Skeleton />}
      {plan && (
        <div className="stack">
          <section className="card" style={{ borderColor: 'var(--c-teal600)' }}>
            <h2>{plan.headline}</h2>
            <p className="small muted">{plan.reassurance}</p>
          </section>
          {(['now', 'today', 'this_week'] as const).map((p) => {
            const steps = plan.steps.filter((s) => s.priority === p);
            if (!steps.length) return null;
            return (
              <section key={p} className="card" aria-labelledby={`p-${p}`}>
                <h2 id={`p-${p}`}>{PRIORITY[p]}</h2>
                <ol className="actions-list">
                  {steps.map((s) => (
                    <li key={s.id} className={p === 'now' ? 'priority-now' : undefined}>
                      <strong>{s.title}</strong>
                      <p style={{ margin: '4px 0' }}>{s.detail}</p>
                      <div className="row small">
                        {s.phone && <span>Call <a className="kbd-number" href={`tel:${s.phone.replace(/\s/g, '')}`}>{s.phone}</a></span>}
                        {s.officialUrl && <ExternalLink href={s.officialUrl}>Official guidance</ExternalLink>}
                        {s.internalHref && <Link href={s.internalHref}>Open in VERITY →</Link>}
                      </div>
                    </li>
                  ))}
                </ol>
              </section>
            );
          })}
          <section className="card row">
            {saved ? (
              <button type="button" className="btn btn-primary" onClick={() => router.push(`/incidents/${saved}`)}>Open incident</button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={saveToIncident} disabled={busy}>{incidentId ? 'Save plan to this incident' : 'Save plan as an incident'}</button>
            )}
            <Link href="/rescue" className="btn btn-secondary">Payment Rescue guides</Link>
            <button type="button" className="btn btn-ghost" onClick={() => window.print()}>Print plan</button>
          </section>
        </div>
      )}
    </div>
  );
}

export default function CaseworkerPage() {
  return (
    <Suspense fallback={<Skeleton />}>
      <CaseworkerInner />
    </Suspense>
  );
}
