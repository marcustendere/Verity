'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import type { FamilyScope } from '@verity/core';
import { ErrorState, Notice, PageHead, Skeleton } from '@/components/ui';
import { api } from '@/lib/client';

const SCOPE_TEXT: Record<FamilyScope, string> = {
  high_risk_alerts: 'How many of your checks were high-risk in the last 30 days, and when — never the content.',
  incident_status: 'How many incidents you have open — never titles, notes or evidence.',
};

export default function JoinFamilyPage() {
  const [token, setToken] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ groupName: string; inviteeLabel: string; role: string; scopes: FamilyScope[]; expiresAt: string } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [consent, setConsent] = useState(false);
  const [joined, setJoined] = useState(false);

  useEffect(() => {
    // The token lives in the URL fragment, which browsers never send to servers.
    const t = window.location.hash.slice(1);
    setToken(t || '');
    if (t) api<{ preview: typeof preview }>('/api/v1/family/preview', { method: 'POST', json: { token: t } }).then((r) => setPreview(r.preview)).catch(setError);
  }, []);

  if (token === null) return <Skeleton />;
  return (
    <div className="stack" style={{ maxWidth: 640 }}>
      <PageHead title="Join a family group" />
      {!token && <Notice tone="warning">This link is incomplete. Ask the person who invited you to send it again.</Notice>}
      {error ? <ErrorState error={error} /> : null}
      {token && !preview && !error && <Skeleton lines={3} />}
      {preview && !joined && (
        <section className="card stack">
          <p>You&apos;ve been invited to <strong>{preview.groupName}</strong> as a <strong>{preview.role}</strong>.</p>
          <h2>If you join, the group owner will see:</h2>
          <ul>{preview.scopes.map((s) => <li key={s}>{SCOPE_TEXT[s]}</li>)}</ul>
          <p className="small muted">They will not see your messages, links, evidence or anything else. You can stop sharing at any time from the Family page, and they will be able to see that you have stopped.</p>
          <label className="check-row">
            <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
            <span>I understand and agree to share exactly the items above.</span>
          </label>
          <div className="row">
            <button className="btn btn-primary" disabled={!consent} onClick={() => api('/api/family/accept', { method: 'POST', json: { token, consent: true } }).then(() => setJoined(true)).catch(setError)}>Join and share</button>
            <Link href="/" className="btn btn-secondary">No thanks</Link>
          </div>
        </section>
      )}
      {joined && <Notice tone="success">You&apos;ve joined. <Link href="/family">Manage what you share</Link></Notice>}
    </div>
  );
}
