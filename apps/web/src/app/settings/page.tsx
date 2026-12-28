'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import type { Settings } from '@verity/core';
import { ErrorState, Notice, PageHead, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

interface Me {
  user: { id: string; mode: string; email: string | null; isAdmin: boolean };
  settings: Settings;
  audit: { id: string; action: string; resourceType: string; outcome: string; createdAt: string }[];
  capabilities: Record<string, string>;
}

export default function SettingsPage() {
  const [me, setMe] = useState<Me | null>(null);
  const [draft, setDraft] = useState<Settings | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  const [confirmText, setConfirmText] = useState('');
  const [deleted, setDeleted] = useState(false);

  const load = useCallback(() => {
    setError(null);
    api<Me>('/api/me').then((m) => { setMe(m); setDraft(m.settings); }).catch(setError);
  }, []);
  useEffect(load, [load]);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!draft) return;
    setSaved(false);
    try {
      await api('/api/me', { method: 'PATCH', json: { displayName: draft.displayName, storeChecks: draft.storeChecks, retentionDays: draft.retentionDays, notifyHighRisk: draft.notifyHighRisk, notifyRadar: draft.notifyRadar } });
      setSaved(true);
      load();
    } catch (err) {
      setError(err);
    }
  }

  if (deleted) return <Notice tone="success">Your VERITY data has been deleted. <Link href="/">Return home</Link></Notice>;
  return (
    <div className="stack" style={{ maxWidth: 820 }}>
      <PageHead title="Settings">Your profile, privacy, notifications and data.</PageHead>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!me && !error && <Skeleton lines={6} />}
      {me && draft && (
        <>
          <form className="card stack" onSubmit={save} aria-labelledby="privacy-title">
            <h2 id="privacy-title">Profile & privacy</h2>
            <div className="field">
              <label htmlFor="dn">Display name</label>
              <input id="dn" type="text" value={draft.displayName} maxLength={60} onChange={(e) => setDraft({ ...draft, displayName: e.target.value })} />
            </div>
            <label className="check-row">
              <input type="checkbox" checked={draft.storeChecks} onChange={(e) => setDraft({ ...draft, storeChecks: e.target.checked })} />
              <span><strong>Allow saving checks</strong><br /><span className="hint">When off, checks are analysed and immediately discarded.</span></span>
            </label>
            <div className="field">
              <label htmlFor="ret">Keep saved checks for</label>
              <select id="ret" value={draft.retentionDays} onChange={(e) => setDraft({ ...draft, retentionDays: Number(e.target.value) as Settings['retentionDays'] })}>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
                <option value={365}>1 year</option>
              </select>
              <span className="hint">Applies to new checks. Evidence files stay until you delete them.</span>
            </div>
            <h2>Notifications</h2>
            <p className="small muted">Preferences are saved now; this version does not send emails or push notifications yet.</p>
            <label className="check-row"><input type="checkbox" checked={draft.notifyHighRisk} onChange={(e) => setDraft({ ...draft, notifyHighRisk: e.target.checked })} /><span>Family high-risk alerts</span></label>
            <label className="check-row"><input type="checkbox" checked={draft.notifyRadar} onChange={(e) => setDraft({ ...draft, notifyRadar: e.target.checked })} /><span>New Scam Radar advisories</span></label>
            {saved && <Notice tone="success">Settings saved.</Notice>}
            <div><button className="btn btn-primary">Save settings</button></div>
          </form>

          <section className="card stack" aria-labelledby="security-title">
            <h2 id="security-title">Account & security</h2>
            {me.user.mode === 'demo' ? (
              <p>You are using <strong>demo mode</strong>: a private, signed session cookie on this browser identifies you. There is no password. To use VERITY across devices, the operator must connect Supabase Auth (email sign-in with optional MFA).</p>
            ) : (
              <p>Signed in as <strong>{me.user.email}</strong>. Manage multi-factor authentication and sessions in your account provider settings.</p>
            )}
            <p className="small muted">Current session started on this device. Session ID is never shown or logged.</p>
            <form method="post" action="/auth/signout"><button className="btn btn-secondary btn-sm">{me.user.mode === 'demo' ? 'End demo session on this browser' : 'Sign out'}</button></form>
            {me.user.isAdmin && <Link href="/ops">Operations console</Link>}
          </section>

          <section className="card stack" aria-labelledby="data-title">
            <h2 id="data-title">Your data</h2>
            <div className="row">
              <a className="btn btn-secondary" href="/api/me/export" download>Export all my data (JSON)</a>
              <Link className="btn btn-ghost" href="/vault">Evidence Vault</Link>
            </div>
            <div className="field">
              <label htmlFor="del">Delete my account and data</label>
              <span className="hint">Permanently deletes checks, incidents, evidence, family sharing and settings. Download anything you need first. Type DELETE to confirm.</span>
              <input id="del" type="text" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} autoComplete="off" />
            </div>
            <div>
              <button className="btn btn-danger" disabled={confirmText !== 'DELETE'} onClick={() => api('/api/me?confirm=DELETE', { method: 'DELETE' }).then(() => setDeleted(true)).catch(setError)}>Delete everything</button>
            </div>
          </section>

          <section className="card" aria-labelledby="activity-title">
            <h2 id="activity-title">Recent security activity</h2>
            {me.audit.length === 0 ? <p className="muted">No activity yet.</p> : (
              <ul className="list-plain small">{me.audit.map((a) => <li key={a.id}>{formatDate(a.createdAt)} — {a.action.replace(/[._]/g, ' ')} ({a.outcome})</li>)}</ul>
            )}
          </section>

          <section className="card" aria-labelledby="cap-title">
            <h2 id="cap-title">Service status</h2>
            <ul className="small">{Object.entries(me.capabilities).map(([k, v]) => <li key={k}>{k}: {v}</li>)}</ul>
          </section>
        </>
      )}
    </div>
  );
}
