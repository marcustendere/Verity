'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import type { CampaignCandidate, CheckRecord } from '@verity/core';
import { VerdictBadge } from '@/components/Assessment';
import { EmptyState, ErrorState, PageHead, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

export default function ChecksPage() {
  const [checks, setChecks] = useState<CheckRecord[] | null>(null);
  const [campaigns, setCampaigns] = useState<{ candidates: CampaignCandidate[]; note: string } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    setError(null);
    Promise.all([api<{ checks: CheckRecord[] }>('/api/checks'), api<{ candidates: CampaignCandidate[]; note: string }>('/api/v1/campaigns')])
      .then(([c, k]) => {
        setChecks(c.checks);
        setCampaigns(k);
      })
      .catch(setError);
  }, []);
  useEffect(load, [load]);
  const byId = new Map((checks ?? []).map((c) => [c.id, c]));

  return (
    <div className="stack">
      <PageHead title="Your checks" action={<Link href="/check" className="btn btn-primary">New check</Link>}>Saved checks are deleted automatically after your retention period.</PageHead>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!checks && !error && <Skeleton lines={5} />}
      {campaigns && campaigns.candidates.length > 0 && (
        <section className="card" aria-labelledby="campaigns-title">
          <h2 id="campaigns-title">Possible repeat campaigns</h2>
          <p className="small muted">{campaigns.note}</p>
          <ul className="list-plain">
            {campaigns.candidates.map((c) => (
              <li key={c.clusterId}>
                <span className="badge badge-meaningful">Candidate</span> {c.reason}
                <div className="small muted">
                  {formatDate(c.firstSeen, false)} – {formatDate(c.lastSeen, false)}
                  {c.sharedIndicators.length > 0 && <> · shared: {c.sharedIndicators.map((s) => <span key={s} className="indicator" style={{ marginRight: 4 }}>{s.replace(/\./g, '[.]')}</span>)}</>}
                </div>
                <div className="row small">{c.memberIds.map((id) => <Link key={id} href={`/checks/${id}`}>{byId.get(id)?.redactedInput.slice(0, 40) ?? id}…</Link>)}</div>
              </li>
            ))}
          </ul>
        </section>
      )}
      {checks && checks.length === 0 && (
        <div className="card"><EmptyState emoji="🔍" title="No saved checks" action={<Link href="/check" className="btn btn-primary">Check something</Link>}>Tick “Save this check” when you run a check to keep it here.</EmptyState></div>
      )}
      {checks && checks.length > 0 && (
        <section className="card">
          <ul className="list-plain">
            {checks.map((c) => (
              <li key={c.id} className="row between">
                <Link href={`/checks/${c.id}`} style={{ flex: 1, minWidth: 0 }}>
                  <span style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{c.redactedInput}</span>
                </Link>
                <span className="small muted">{formatDate(c.createdAt)}</span>
                <VerdictBadge verdict={c.verdict} />
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
