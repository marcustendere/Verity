'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import type { Incident } from '@verity/core';
import { EmptyState, ErrorState, PageHead, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

export default function IncidentsPage() {
  const [items, setItems] = useState<Incident[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [filter, setFilter] = useState<'all' | 'open' | 'resolved'>('open');
  const load = useCallback(() => {
    setError(null);
    api<{ incidents: Incident[] }>('/api/incidents').then((r) => setItems(r.incidents)).catch(setError);
  }, []);
  useEffect(load, [load]);
  const shown = (items ?? []).filter((i) => filter === 'all' || (filter === 'open' ? i.status !== 'resolved' : i.status === 'resolved'));
  return (
    <div className="stack">
      <PageHead title="Incidents" action={<Link href="/incidents/new" className="btn btn-primary">New incident</Link>}>Keep everything about a scam in one place: evidence, notes, actions and a timeline you can export.</PageHead>
      <div className="tabs" role="tablist" aria-label="Filter incidents">
        {(['open', 'resolved', 'all'] as const).map((f) => (
          <button key={f} type="button" role="tab" className="tab" aria-selected={filter === f} onClick={() => setFilter(f)}>{f[0]!.toUpperCase() + f.slice(1)}</button>
        ))}
      </div>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!items && !error && <Skeleton lines={4} />}
      {items && shown.length === 0 && (
        <div className="card"><EmptyState emoji="🗂" title={filter === 'open' ? 'No open incidents' : 'Nothing here'} action={<Link href="/incidents/new" className="btn btn-secondary btn-sm">Start an incident</Link>}>Create one if something has happened, so you have a record for your bank or the police.</EmptyState></div>
      )}
      {shown.length > 0 && (
        <section className="card">
          <ul className="list-plain">
            {shown.map((i) => (
              <li key={i.id}>
                <Link href={`/incidents/${i.id}`}><strong>{i.title}</strong></Link>
                <div className="small muted">{i.incidentType.replace(/_/g, ' ')} · {i.status} · severity {i.severity} · updated {formatDate(i.updatedAt)}</div>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
