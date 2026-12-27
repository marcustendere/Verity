'use client';

import { useCallback, useEffect, useState } from 'react';
import { ErrorState, Notice, PageHead, Skeleton } from '@/components/ui';
import { api, ClientApiError } from '@/lib/client';

interface Ops { rulesetVersion: string; mode: string; dependencies: Record<string, string>; warnings: string[]; sourceReview: { id: string; name: string; url: string; verifiedOn: string }[]; advisories: { id: string; title: string; sourceQuality: string; status: string; isDemo: boolean }[] }

export default function OpsPage() {
  const [d, setD] = useState<Ops | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => { setError(null); api<Ops>('/api/ops').then(setD).catch(setError); }, []);
  useEffect(load, [load]);
  if (error instanceof ClientApiError && error.status === 403) return <Notice tone="warning">This area is restricted to VERITY operations staff.</Notice>;
  return (
    <div className="stack">
      <PageHead title="Operations">Health diagnostics and source review. Admin access is separate from user roles and every view is audited.</PageHead>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!d && !error && <Skeleton />}
      {d && (
        <>
          {d.warnings.map((w) => <Notice key={w} tone="warning">{w}</Notice>)}
          <section className="card"><h2>Health</h2><ul className="small"><li>Ruleset {d.rulesetVersion}</li><li>Mode {d.mode}</li>{Object.entries(d.dependencies).map(([k, v]) => <li key={k}>{k}: {v}</li>)}</ul></section>
          <section className="card"><h2>Official source review</h2><ul className="small">{d.sourceReview.map((s) => <li key={s.id}><a href={s.url} target="_blank" rel="noopener noreferrer">{s.name}</a> — verified {s.verifiedOn}</li>)}</ul></section>
          <section className="card"><h2>Advisories</h2><ul className="small">{d.advisories.map((a) => <li key={a.id}>{a.title} — {a.sourceQuality}, {a.status}{a.isDemo ? ' (demo)' : ''}</li>)}</ul></section>
        </>
      )}
    </div>
  );
}
