'use client';

import { useCallback, useEffect, useState } from 'react';
import type { FamilyScope } from '@verity/core';
import { ConfirmButton, EmptyState, ErrorState, Notice, PageHead, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

interface Family {
  ownedGroup: { id: string; name: string; createdAt: string } | null;
  members: { membershipId: string; displayName: string; role: string; scopes: FamilyScope[]; highRiskChecks30d: number | null; lastHighRiskAt: string | null; openIncidents: number | null }[];
  invitations: { id: string; inviteeLabel: string; role: string; scopes: FamilyScope[]; expiresAt: string; acceptedAt: string | null; revokedAt: string | null }[];
  memberships: { membershipId: string; groupName: string; ownerName: string; role: string; scopes: FamilyScope[]; consentedAt: string | null }[];
}

const SCOPE_TEXT: Record<FamilyScope, { title: string; detail: string }> = {
  high_risk_alerts: { title: 'High-risk alerts', detail: 'How many of their checks were high-risk in the last 30 days, and when. Never the message, link or any content.' },
  incident_status: { title: 'Open incident count', detail: 'How many incidents they have open. Never titles, notes or evidence.' },
};

export default function FamilyPage() {
  const [f, setF] = useState<Family | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [groupName, setGroupName] = useState('My family');
  const [label, setLabel] = useState('');
  const [role, setRole] = useState<'member' | 'guardian'>('member');
  const [scopes, setScopes] = useState<FamilyScope[]>(['high_risk_alerts']);
  const [inviteUrl, setInviteUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const load = useCallback(() => {
    setError(null);
    api<{ family: Family }>('/api/family').then((r) => setF(r.family)).catch(setError);
  }, []);
  useEffect(load, [load]);

  async function act(fn: () => Promise<unknown>) {
    setActionError(null);
    try {
      await fn();
      load();
    } catch (e) {
      setActionError(e);
    }
  }

  return (
    <div className="stack">
      <PageHead title="Family protection">Look out for the people you care about — openly. Every member chooses what to share, sees exactly what is shared, and can stop at any time. There is no hidden monitoring.</PageHead>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {actionError ? <ErrorState error={actionError} /> : null}
      {!f && !error && <Skeleton lines={4} />}
      {f && !f.ownedGroup && (
        <section className="card stack">
          <h2>Start a family group</h2>
          <p>You&apos;ll be the group owner. Invite people with a private link; they decide whether to join and what to share with you.</p>
          <form className="row" onSubmit={(e) => { e.preventDefault(); act(() => api('/api/family', { method: 'POST', json: { name: groupName } })); }}>
            <div className="field" style={{ flex: 1, minWidth: 200 }}>
              <label htmlFor="gname">Group name</label>
              <input id="gname" type="text" value={groupName} maxLength={60} onChange={(e) => setGroupName(e.target.value)} />
            </div>
            <button className="btn btn-primary" style={{ alignSelf: 'flex-end' }} disabled={groupName.trim().length < 2}>Create group</button>
          </form>
        </section>
      )}
      {f?.ownedGroup && (
        <>
          <section className="card" aria-labelledby="members-title">
            <h2 id="members-title">{f.ownedGroup.name}</h2>
            {f.members.length === 0 ? (
              <EmptyState emoji="👪" title="No one has joined yet">Invite someone below. Nothing is shared until they accept.</EmptyState>
            ) : (
              <ul className="list-plain">
                {f.members.map((m) => (
                  <li key={m.membershipId} className="stack-sm">
                    <div className="row between">
                      <strong>{m.displayName}</strong>
                      <ConfirmButton label="Remove" confirmLabel="Remove member" onConfirm={() => act(() => api(`/api/family/memberships/${m.membershipId}`, { method: 'DELETE' }))} />
                    </div>
                    <div className="small">Shares: {m.scopes.map((s) => SCOPE_TEXT[s].title).join(', ')}</div>
                    {m.highRiskChecks30d !== null && <div className="small">{m.highRiskChecks30d ? `⚠️ ${m.highRiskChecks30d} high-risk check(s) in 30 days — latest ${formatDate(m.lastHighRiskAt)}` : 'No high-risk checks in the last 30 days.'}</div>}
                    {m.openIncidents !== null && <div className="small">Open incidents: {m.openIncidents}</div>}
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="card stack" aria-labelledby="invite-title">
            <h2 id="invite-title">Invite someone</h2>
            <form className="stack" onSubmit={(e) => { e.preventDefault(); act(async () => { const r = await api<{ inviteUrl: string }>('/api/family/invitations', { method: 'POST', json: { inviteeLabel: label, role, scopes } }); setInviteUrl(r.inviteUrl); setCopied(false); setLabel(''); }); }}>
              <div className="field">
                <label htmlFor="ilabel">Who is it for?</label>
                <input id="ilabel" type="text" value={label} maxLength={60} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Mum" />
              </div>
              <div className="field">
                <label htmlFor="irole">Their role</label>
                <select id="irole" value={role} onChange={(e) => setRole(e.target.value as 'member')}>
                  <option value="member">Member — shares with you</option>
                  <option value="guardian">Guardian — a trusted helper who shares with you</option>
                </select>
              </div>
              <fieldset style={{ border: 0, padding: 0, margin: 0 }} className="stack-sm">
                <legend><strong>What they&apos;ll be asked to share</strong></legend>
                {(Object.keys(SCOPE_TEXT) as FamilyScope[]).map((s) => (
                  <label key={s} className="check-row">
                    <input type="checkbox" checked={scopes.includes(s)} onChange={(e) => setScopes((p) => (e.target.checked ? [...p, s] : p.filter((x) => x !== s)))} />
                    <span><strong>{SCOPE_TEXT[s].title}</strong><br /><span className="hint">{SCOPE_TEXT[s].detail}</span></span>
                  </label>
                ))}
              </fieldset>
              <div><button className="btn btn-primary" disabled={!label.trim() || scopes.length === 0}>Create invitation link</button></div>
            </form>
            {inviteUrl && (
              <Notice tone="success">
                <p style={{ margin: '0 0 6px' }}><strong>Send this private link yourself</strong> (VERITY does not send messages). It works once and expires in 7 days.</p>
                <p className="indicator" style={{ margin: '0 0 6px' }}>{inviteUrl}</p>
                <button type="button" className="btn btn-secondary btn-sm" onClick={async () => { await navigator.clipboard.writeText(inviteUrl); setCopied(true); }}>{copied ? 'Copied' : 'Copy link'}</button>
              </Notice>
            )}
            {f.invitations.length > 0 && (
              <>
                <h3>Invitations</h3>
                <ul className="list-plain">
                  {f.invitations.map((i) => (
                    <li key={i.id} className="row between">
                      <span>{i.inviteeLabel} · {i.role} · <span className="small muted">{i.acceptedAt ? `accepted ${formatDate(i.acceptedAt)}` : i.revokedAt ? 'revoked' : new Date(i.expiresAt) < new Date() ? 'expired' : `expires ${formatDate(i.expiresAt)}`}</span></span>
                      {!i.acceptedAt && !i.revokedAt && <ConfirmButton label="Revoke" confirmLabel="Revoke invitation" onConfirm={() => act(() => api(`/api/family/invitations/${i.id}`, { method: 'DELETE' }))} />}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>
        </>
      )}
      {f && f.memberships.length > 0 && (
        <section className="card" aria-labelledby="sharing-title">
          <h2 id="sharing-title">Groups you share with</h2>
          <ul className="list-plain">
            {f.memberships.map((m) => (
              <li key={m.membershipId} className="row between">
                <span><strong>{m.groupName}</strong><br /><span className="small">You share: {m.scopes.map((s) => SCOPE_TEXT[s].title).join(', ')} · since {formatDate(m.consentedAt)}</span></span>
                <ConfirmButton label="Stop sharing" confirmLabel="Stop sharing now" onConfirm={() => act(() => api(`/api/family/memberships/${m.membershipId}`, { method: 'DELETE' }))} />
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
