'use client';

import Link from 'next/link';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import type { CheckRecord, EvidenceItem, Incident, IncidentEvent } from '@verity/core';
import { dedupeTimeline } from '@verity/core';
import { VerdictBadge } from '@/components/Assessment';
import { BackLink, ConfirmButton, ErrorState, Notice, Skeleton } from '@/components/ui';
import { api, formatBytes, formatDate } from '@/lib/client';

interface Bundle { incident: Incident; events: IncidentEvent[]; evidence: EvidenceItem[]; checks: CheckRecord[] }

function describe(e: IncidentEvent): string {
  const d = e.details as Record<string, unknown>;
  switch (e.eventType) {
    case 'created': return 'Incident created';
    case 'note': return String(d.text ?? '');
    case 'action_recorded': return `Action taken: ${String(d.text ?? '')}`;
    case 'status_changed': return `Status changed from ${String(d.from)} to ${String(d.to)}`;
    case 'evidence_added': return `Evidence added: ${String(d.fileName)}`;
    case 'evidence_deleted': return `Evidence deleted: ${String(d.fileName)}`;
    case 'check_linked': return `Check linked (${String(d.verdict).replace(/_/g, ' ')})`;
    case 'caseworker_plan': return `Caseworker plan: ${String(d.headline)}`;
    case 'exported': return 'Summary exported';
    default: return 'Details updated';
  }
}

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [b, setB] = useState<Bundle | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [note, setNote] = useState('');
  const [noteType, setNoteType] = useState<'note' | 'action_recorded'>('note');
  const [uploading, setUploading] = useState(false);
  const [flash, setFlash] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(() => {
    setError(null);
    api<Bundle>(`/api/incidents/${id}`).then(setB).catch(setError);
  }, [id]);
  useEffect(load, [load]);

  async function act(fn: () => Promise<unknown>, msg?: string) {
    setActionError(null);
    try {
      await fn();
      if (msg) setFlash(msg);
      load();
    } catch (e) {
      setActionError(e);
    }
  }

  async function upload(file: File | undefined) {
    if (!file) return;
    setUploading(true);
    const fd = new FormData();
    fd.append('file', file);
    await act(() => api(`/api/incidents/${id}/evidence`, { method: 'POST', body: fd }), `${file.name} added to the Evidence Vault.`);
    setUploading(false);
    if (fileRef.current) fileRef.current.value = '';
  }

  async function download(evId: string) {
    await act(async () => {
      const r = await api<{ url: string }>(`/api/evidence/${evId}/url`);
      window.location.assign(r.url);
    });
  }

  if (error) return <div className="stack"><BackLink href="/incidents">Incidents</BackLink><ErrorState error={error} onRetry={load} /></div>;
  if (!b) return <Skeleton lines={6} />;
  const i = b.incident;

  return (
    <div className="stack">
      <BackLink href="/incidents">Incidents</BackLink>
      <header className="row between">
        <div>
          <h1>{i.title}</h1>
          <p className="muted small">{i.incidentType.replace(/_/g, ' ')} · opened {formatDate(i.createdAt)} · reference {i.id.slice(0, 8)}</p>
        </div>
        <div className="row">
          <a className="btn btn-secondary btn-sm" href={`/api/incidents/${i.id}/export?format=md`} download>Export summary</a>
          <a className="btn btn-ghost btn-sm" href={`/api/incidents/${i.id}/export?format=json`} download>Export JSON</a>
        </div>
      </header>
      {flash && <Notice tone="success">{flash}</Notice>}
      {actionError ? <ErrorState error={actionError} /> : null}

      <div className="grid grid-2">
        <section className="card stack" aria-labelledby="status-title">
          <h2 id="status-title">Status</h2>
          <div className="row">
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="status">Status</label>
              <select id="status" value={i.status} onChange={(e) => act(() => api(`/api/incidents/${i.id}`, { method: 'PATCH', json: { status: e.target.value } }), 'Status updated.')}>
                <option value="open">Open</option>
                <option value="monitoring">Monitoring</option>
                <option value="resolved">Resolved</option>
              </select>
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="severity">Severity</label>
              <select id="severity" value={i.severity} onChange={(e) => act(() => api(`/api/incidents/${i.id}`, { method: 'PATCH', json: { severity: e.target.value } }), 'Severity updated.')}>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>
          {i.summary && <p>{i.summary}</p>}
          <div className="row">
            <Link className="btn btn-primary btn-sm" href={`/caseworker?incident=${i.id}`}>Get a recovery plan</Link>
            <Link className="btn btn-secondary btn-sm" href={`/check?incident=${i.id}`}>Check a related message</Link>
          </div>
        </section>

        <section className="card stack" aria-labelledby="evidence-title">
          <h2 id="evidence-title">Evidence</h2>
          <div className="field">
            <label htmlFor="evidence-file">Add a screenshot, PDF or text file</label>
            <span className="hint">Max 10 MB. Files are private, checked by content type and never opened by VERITY.</span>
            <input ref={fileRef} id="evidence-file" type="file" accept=".png,.jpg,.jpeg,.webp,.gif,.pdf,.txt,.eml" onChange={(e) => upload(e.target.files?.[0])} disabled={uploading} />
          </div>
          {uploading && <Skeleton lines={1} label="Uploading" />}
          {b.evidence.length === 0 ? (
            <p className="muted small">No evidence yet.</p>
          ) : (
            <ul className="list-plain">
              {b.evidence.map((e) => (
                <li key={e.id} className="row between">
                  <span style={{ minWidth: 0 }}>
                    <strong>{e.fileName}</strong>
                    <span className="small muted" style={{ display: 'block' }}>{formatBytes(e.fileSize)} · {formatDate(e.createdAt)} · SHA-256 {e.sha256.slice(0, 12)}…</span>
                  </span>
                  <span className="row">
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => download(e.id)}>Download</button>
                    <ConfirmButton label="Delete" confirmLabel="Delete file" onConfirm={() => act(() => api(`/api/evidence/${e.id}`, { method: 'DELETE' }), 'File deleted.')} />
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="card stack" aria-labelledby="timeline-title">
        <h2 id="timeline-title">Timeline</h2>
        <form
          className="stack-sm"
          onSubmit={(e) => {
            e.preventDefault();
            if (!note.trim()) return;
            act(() => api(`/api/incidents/${i.id}/events`, { method: 'POST', json: { eventType: noteType, text: note } }), 'Added to the timeline.').then(() => setNote(''));
          }}
        >
          <div className="field">
            <label htmlFor="note">Add to the timeline</label>
            <textarea id="note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={5000} style={{ minHeight: 90 }} placeholder="e.g. Called my bank at 14:10, reference 12345" />
          </div>
          <div className="row">
            <select aria-label="Entry type" value={noteType} onChange={(e) => setNoteType(e.target.value as 'note')} style={{ width: 'auto' }}>
              <option value="note">Note</option>
              <option value="action_recorded">Action I took</option>
            </select>
            <button type="submit" className="btn btn-primary btn-sm" disabled={!note.trim()}>Add</button>
          </div>
        </form>
        <ol className="timeline">
          {dedupeTimeline(b.events).reverse().map((e) => (
            <li key={e.id}>
              <div className="small muted">{formatDate(e.createdAt)}</div>
              <div style={{ whiteSpace: 'pre-wrap' }}>{describe(e)}</div>
            </li>
          ))}
        </ol>
      </section>

      {b.checks.length > 0 && (
        <section className="card" aria-labelledby="checks-title">
          <h2 id="checks-title">Linked checks</h2>
          <ul className="list-plain">
            {b.checks.map((c) => (
              <li key={c.id} className="row between"><Link href={`/checks/${c.id}`}>{c.redactedInput.slice(0, 80)}</Link><VerdictBadge verdict={c.verdict} /></li>
            ))}
          </ul>
        </section>
      )}

      <section className="card row between">
        <span className="small muted">Deleting removes the incident, its timeline and all its evidence files permanently.</span>
        <ConfirmButton label="Delete incident" confirmLabel="Yes, delete everything" onConfirm={async () => { await api(`/api/incidents/${i.id}`, { method: 'DELETE' }); router.push('/incidents'); }} />
      </section>
    </div>
  );
}
