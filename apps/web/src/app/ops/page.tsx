'use client';

import { useCallback, useEffect, useState } from 'react';
import { ErrorState, Notice, PageHead, Skeleton } from '@/components/ui';
import { api, ClientApiError, formatDate } from '@/lib/client';

interface IntelSource { id: string; name: string; kind: string; usePolicy: string; licence: string; termsUrl: string; requiredEnv: string[]; activeRecords: number; health: { lastRunAt: string | null; lastStatus: string; lastSuccessAt: string | null; lastReason?: string } | null }
interface Intel { storage: string; indexSize: number; lastError: string | null; sources: IntelSource[]; notWired: readonly { name: string; url: string; reason: string }[]; jobs: { job: string; startedAt: string; outcome: string }[]; clusters: { id: string; label: string; members: number; reason: string; lastSeen: string }[]; scenarios: number }
interface Ops { intel: Intel; rulesetVersion: string; mode: string; dependencies: Record<string, string>; warnings: string[]; sourceReview: { id: string; name: string; url: string; verifiedOn: string }[]; advisories: { id: string; title: string; sourceQuality: string; status: string; isDemo: boolean }[] }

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
          <section className="card" aria-labelledby="intel-title">
            <h2 id="intel-title">Intelligence sources</h2>
            <p className="small muted">Storage: {d.intel.storage} · hash index: {d.intel.indexSize} active indicators · scenarios: {d.intel.scenarios}{d.intel.lastError ? ` · last load error: ${d.intel.lastError}` : ''}</p>
            <div style={{ overflowX: 'auto' }}>
              <table className="small">
                <thead><tr><th scope="col">Source</th><th scope="col">Policy</th><th scope="col">Last run</th><th scope="col">Last success</th><th scope="col">Active</th></tr></thead>
                <tbody>
                  {d.intel.sources.map((s) => (
                    <tr key={s.id}>
                      <th scope="row"><a href={s.termsUrl} target="_blank" rel="noopener noreferrer">{s.name}</a></th>
                      <td>{s.usePolicy.replace('_', ' ')}{s.requiredEnv.length ? ` (${s.requiredEnv.join(', ')})` : ''}</td>
                      <td>{s.health?.lastRunAt ? `${formatDate(s.health.lastRunAt)} · ${s.health.lastStatus}` : 'never'}{s.health?.lastReason ? ` — ${s.health.lastReason}` : ''}</td>
                      <td>{s.health?.lastSuccessAt ? formatDate(s.health.lastSuccessAt) : '—'}</td>
                      <td>{s.activeRecords}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <h3 className="small">Reviewed and not wired</h3>
            <ul className="small">{d.intel.notWired.map((n) => <li key={n.name}><a href={n.url} target="_blank" rel="noopener noreferrer">{n.name}</a>: {n.reason}</li>)}</ul>
          </section>
          <section className="card"><h2>Scheduled jobs</h2>{d.intel.jobs.length === 0 ? <p className="small muted">No job runs recorded yet. Jobs run from the “Intelligence refresh” workflow once Supabase secrets are set, or locally with pnpm intel:refresh.</p> : <ul className="small">{[...d.intel.jobs].reverse().map((j) => <li key={`${j.job}-${j.startedAt}`}>{formatDate(j.startedAt)} · {j.job} · {j.outcome}</li>)}</ul>}</section>
          <section className="card"><h2>Campaign candidates (for review)</h2>{d.intel.clusters.length === 0 ? <p className="small muted">No candidates. Candidates are never published automatically.</p> : <ul className="small">{d.intel.clusters.map((c) => <li key={c.id}>{c.label}: {c.members} indicators — {c.reason} (last seen {formatDate(c.lastSeen)})</li>)}</ul>}</section>
          <section className="card"><h2>Official source review</h2><ul className="small">{d.sourceReview.map((s) => <li key={s.id}><a href={s.url} target="_blank" rel="noopener noreferrer">{s.name}</a> — verified {s.verifiedOn}</li>)}</ul></section>
          <section className="card"><h2>Advisories</h2><ul className="small">{d.advisories.map((a) => <li key={a.id}>{a.title} — {a.sourceQuality}, {a.status}{a.isDemo ? ' (demo)' : ''}</li>)}</ul></section>
        </>
      )}
    </div>
  );
}
