'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import type { EvidenceItem } from '@verity/core';
import { ConfirmButton, EmptyState, ErrorState, PageHead, Skeleton } from '@/components/ui';
import { api, formatBytes, formatDate } from '@/lib/client';

interface Vault { evidence: (EvidenceItem & { incidentTitle: string })[]; usageBytes: number; quotaBytes: number; retentionDays: number }

export default function VaultPage() {
  const [v, setV] = useState<Vault | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    setError(null);
    api<Vault>('/api/evidence').then(setV).catch(setError);
  }, []);
  useEffect(load, [load]);
  const pct = v ? Math.min(100, Math.round((v.usageBytes / v.quotaBytes) * 100)) : 0;
  return (
    <div className="stack">
      <PageHead title="Evidence Vault">Private storage for screenshots and documents. Only you can access these files; download links expire after 60 seconds.</PageHead>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!v && !error && <Skeleton lines={4} />}
      {v && (
        <>
          <section className="card stack-sm">
            <div className="row between"><strong>Storage used</strong><span className="small">{formatBytes(v.usageBytes)} of {formatBytes(v.quotaBytes)}</span></div>
            <div className="progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Storage used"><span style={{ width: `${pct}%` }} /></div>
            <p className="small muted" style={{ margin: 0 }}>Evidence stays until you delete it or delete its incident. Saved checks are kept for {v.retentionDays} days. <Link href="/settings">Change retention</Link></p>
          </section>
          {v.evidence.length === 0 ? (
            <div className="card"><EmptyState emoji="🔒" title="Your vault is empty" action={<Link href="/incidents" className="btn btn-secondary btn-sm">Go to incidents</Link>}>Add evidence from inside an incident so it stays with its timeline.</EmptyState></div>
          ) : (
            <section className="card">
              <ul className="list-plain">
                {v.evidence.map((e) => (
                  <li key={e.id} className="row between">
                    <span style={{ minWidth: 0 }}>
                      <strong>{e.fileName}</strong>
                      <span className="small muted" style={{ display: 'block' }}>
                        <Link href={`/incidents/${e.incidentId}`}>{e.incidentTitle}</Link> · {formatBytes(e.fileSize)} · {formatDate(e.createdAt)}
                      </span>
                    </span>
                    <span className="row">
                      <button type="button" className="btn btn-secondary btn-sm" onClick={async () => { try { const r = await api<{ url: string }>(`/api/evidence/${e.id}/url`); window.location.assign(r.url); } catch (err) { setError(err); } }}>Download</button>
                      <ConfirmButton label="Delete" confirmLabel="Delete file" onConfirm={async () => { await api(`/api/evidence/${e.id}`, { method: 'DELETE' }); load(); }} />
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </div>
  );
}
