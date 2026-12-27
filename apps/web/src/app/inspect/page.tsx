'use client';

import { useState } from 'react';
import type { Assessment, InspectionReport } from '@verity/core';
import { FindingsList, VerdictCard } from '@/components/Assessment';
import { ErrorState, Notice, PageHead, Skeleton } from '@/components/ui';
import { api } from '@/lib/client';

type Result = InspectionReport & { assessment: Assessment; liveAvailable: boolean };

export default function InspectPage() {
  const [url, setUrl] = useState('');
  const [live, setLive] = useState(false);
  const [r, setR] = useState<Result | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setR(null);
    try {
      setR(await api<Result>('/api/v1/urls/inspect', { method: 'POST', json: { url, live } }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }
  const c = r?.static.components;
  return (
    <div className="stack">
      <PageHead title="Website Inspector">Break a link down into its parts and see what each part tells us — without visiting it.</PageHead>
      <form className="card stack" onSubmit={run}>
        <div className="field">
          <label htmlFor="url">Web address</label>
          <input id="url" type="text" inputMode="url" spellCheck={false} autoComplete="off" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="Paste the link exactly as you received it" maxLength={2048} />
        </div>
        <label className="check-row">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
          <span>Request live inspection (redirects and connection) if available<br /><span className="hint">Runs only in a separate, isolated service. When it isn&apos;t configured, VERITY analyses the address only.</span></span>
        </label>
        {error ? <ErrorState error={error} /> : null}
        <div><button className="btn btn-primary" disabled={busy || !url.trim()}>{busy ? 'Inspecting…' : 'Inspect'}</button></div>
      </form>
      {busy && <Skeleton lines={5} />}
      {r && c && (
        <div className="stack">
          <VerdictCard a={r.assessment} />
          <section className="card" aria-labelledby="anatomy">
            <h2 id="anatomy">Anatomy of the address</h2>
            {r.static.parseError ? <Notice tone="warning">{r.static.parseError}</Notice> : (
              <dl className="grid grid-2 small" style={{ margin: 0 }}>
                {[
                  ['Real website (registrable domain)', c.registrableDomain],
                  ['Shown as', c.unicodeHostname],
                  ['Full host (defanged)', c.hostname],
                  ['Subdomain', c.subdomain || 'none'],
                  ['Domain ending', c.publicSuffix],
                  ['Scheme', c.scheme],
                  ['Port', c.port || 'default'],
                  ['Path', c.path],
                  ['Query parameters', String(c.queryParameterCount)],
                  ['Embedded second address', r.static.embeddedRedirect ? r.static.embeddedRedirect.replace(/\./g, '[.]') : 'none'],
                ].map(([k, v]) => (
                  <div key={k}><dt className="muted">{k}</dt><dd style={{ margin: 0 }} className="indicator">{v ?? '—'}</dd></div>
                ))}
              </dl>
            )}
          </section>
          <section className="card" aria-labelledby="live">
            <h2 id="live">Live inspection</h2>
            <p><span className="badge">{r.live.status.replace('_', ' ')}</span></p>
            {r.live.redirectChain.length > 0 && (
              <ol>{r.live.redirectChain.map((h, i) => <li key={i}><span className="indicator">{h.url}</span> {h.status && `(HTTP ${h.status})`} {h.signals.length > 0 && `— ${h.signals.map((s) => s.label).join('; ')}`}</li>)}</ol>
            )}
            <ul className="small muted">{r.live.notes.map((n) => <li key={n}>{n}</li>)}</ul>
          </section>
          <FindingsList a={r.assessment} />
        </div>
      )}
    </div>
  );
}
