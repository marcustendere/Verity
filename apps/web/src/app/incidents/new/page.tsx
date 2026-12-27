'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { IncidentTypeSchema } from '@verity/core';
import { BackLink, ErrorState, PageHead } from '@/components/ui';
import { api, ClientApiError } from '@/lib/client';

const LABELS: Record<string, string> = {
  phishing_message: 'Suspicious message or phishing', bank_transfer_fraud: 'Bank transfer / APP fraud', card_fraud: 'Card fraud', crypto_fraud: 'Crypto scam',
  account_takeover: 'Account taken over', identity_theft: 'Identity theft', remote_access: 'Remote access / tech support', purchase_scam: 'Purchase or marketplace scam', other: 'Something else',
};

export default function NewIncidentPage() {
  const router = useRouter();
  const [title, setTitle] = useState('');
  const [type, setType] = useState('phishing_message');
  const [severity, setSeverity] = useState('medium');
  const [summary, setSummary] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const fieldErr = error instanceof ClientApiError ? error.fields : undefined;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ incident: { id: string } }>('/api/incidents', { method: 'POST', json: { title, incidentType: type, severity, summary: summary || undefined } });
      router.push(`/incidents/${r.incident.id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  return (
    <div className="stack" style={{ maxWidth: 720 }}>
      <BackLink href="/incidents">Incidents</BackLink>
      <PageHead title="New incident">A private record of what happened. Only you can see it unless you choose to share its status with family.</PageHead>
      <form className="card stack" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="title">Short title</label>
          <input id="title" type="text" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={140} required aria-invalid={!!fieldErr?.title} aria-describedby={fieldErr?.title ? 'title-err' : undefined} placeholder="e.g. Fake Royal Mail text" />
          {fieldErr?.title && <span id="title-err" className="field-error">{fieldErr.title[0]}</span>}
        </div>
        <div className="field">
          <label htmlFor="type">What kind of incident?</label>
          <select id="type" value={type} onChange={(e) => setType(e.target.value)}>
            {IncidentTypeSchema.options.map((o) => <option key={o} value={o}>{LABELS[o]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="severity">How serious is it?</label>
          <select id="severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="low">Low — no money or details lost</option>
            <option value="medium">Medium — I shared something or I&apos;m unsure</option>
            <option value="high">High — I lost money or account access</option>
            <option value="critical">Critical — losing money right now</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="summary">What happened? <span className="hint">(optional — avoid passwords, PINs or full card numbers)</span></label>
          <textarea id="summary" value={summary} onChange={(e) => setSummary(e.target.value)} maxLength={2000} />
        </div>
        {error && !fieldErr ? <ErrorState error={error} /> : null}
        <div className="row"><button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Creating…' : 'Create incident'}</button></div>
      </form>
    </div>
  );
}
