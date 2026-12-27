'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { Advisory, CheckRecord, Incident, Settings } from '@verity/core';
import { VerdictBadge } from '@/components/Assessment';
import { EmptyState, ErrorState, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

interface Dashboard {
  mode: string;
  settings: Settings;
  recentChecks: CheckRecord[];
  openIncidents: Incident[];
  family: { hasGroup: boolean; members: number; pendingInvites: number; alerts: { name: string; count: number; lastAt: string | null }[]; sharingWith: number };
  advisories: Advisory[];
}

export default function HomePage() {
  const router = useRouter();
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    setError(null);
    api<Dashboard>('/api/dashboard')
      .then((d) => {
        if (!d.settings.onboarded) router.replace('/welcome');
        else setData(d);
      })
      .catch(setError);
  }, [router]);
  useEffect(load, [load]);

  return (
    <div className="stack">
      <section className="hero">
        <h1>{data?.settings.displayName ? `Hello, ${data.settings.displayName}.` : 'Check it before you trust it.'}</h1>
        <p>Paste a message, link, phone number or screenshot. VERITY shows you the evidence, what it means and exactly what to do next.</p>
        <div className="row" style={{ marginTop: 16 }}>
          <Link href="/check" className="btn btn-primary">Check something suspicious</Link>
          <Link href="/caseworker" className="btn btn-secondary">I think I&apos;ve been scammed</Link>
        </div>
      </section>

      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!data && !error && <div className="card"><Skeleton lines={4} label="Loading your dashboard" /></div>}

      {data && (
        <div className="grid grid-2">
          <section className="card" aria-labelledby="recent-title">
            <div className="row between"><h2 id="recent-title">Recent checks</h2><Link href="/checks" className="small">See all</Link></div>
            {data.recentChecks.length === 0 ? (
              <EmptyState emoji="🔍" title="No saved checks yet" action={<Link href="/check" className="btn btn-secondary btn-sm">Run your first check</Link>}>
                Checks you choose to save appear here.
              </EmptyState>
            ) : (
              <ul className="list-plain">
                {data.recentChecks.map((c) => (
                  <li key={c.id}>
                    <Link href={`/checks/${c.id}`} className="row between" style={{ textDecoration: 'none', color: 'inherit' }}>
                      <span style={{ minWidth: 0, flex: 1 }}>
                        <span style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{c.redactedInput}</span>
                        <span className="small muted">{formatDate(c.createdAt)}</span>
                      </span>
                      <VerdictBadge verdict={c.verdict} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="card" aria-labelledby="cases-title">
            <div className="row between"><h2 id="cases-title">Open incidents</h2><Link href="/incidents" className="small">All cases</Link></div>
            {data.openIncidents.length === 0 ? (
              <EmptyState emoji="🗂" title="No open incidents" action={<Link href="/incidents/new" className="btn btn-secondary btn-sm">Start an incident</Link>}>
                If something has happened, an incident keeps evidence, notes and steps in one timeline.
              </EmptyState>
            ) : (
              <ul className="list-plain">
                {data.openIncidents.map((i) => (
                  <li key={i.id}>
                    <Link href={`/incidents/${i.id}`}>{i.title}</Link>
                    <div className="small muted">{i.status} · {i.severity} · updated {formatDate(i.updatedAt)}</div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="card" aria-labelledby="family-title">
            <h2 id="family-title">Family protection</h2>
            {data.family.alerts.length > 0 ? (
              <ul className="list-plain">
                {data.family.alerts.map((a) => (
                  <li key={a.name}>⚠️ <strong>{a.name}</strong> checked {a.count} high-risk item{a.count > 1 ? 's' : ''} in the last 30 days (latest {formatDate(a.lastAt)}). Consider giving them a call.</li>
                ))}
              </ul>
            ) : data.family.hasGroup ? (
              <p>{data.family.members} member{data.family.members === 1 ? '' : 's'} sharing with you{data.family.pendingInvites ? ` · ${data.family.pendingInvites} invitation(s) pending` : ''}. No high-risk alerts.</p>
            ) : (
              <p className="muted">Look out for each other — with consent. Family members choose exactly what to share and can stop at any time.</p>
            )}
            <Link href="/family" className="btn btn-secondary btn-sm">{data.family.hasGroup ? 'Manage family' : 'Set up Family protection'}</Link>
          </section>

          <section className="card" aria-labelledby="radar-title">
            <div className="row between"><h2 id="radar-title">Scam Radar</h2><Link href="/radar" className="small">All advisories</Link></div>
            <ul className="list-plain">
              {data.advisories.map((a) => (
                <li key={a.id}>
                  <span className={`badge ${a.isDemo ? 'badge-demo' : 'badge-official'}`}>{a.isDemo ? 'Demo data' : 'Official source'}</span>{' '}
                  <strong>{a.title}</strong>
                  <div className="small muted">{a.sourceName}{a.publishedAt ? ` · ${formatDate(a.publishedAt, false)}` : ''}</div>
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}

      <section className="grid grid-3" aria-label="Quick help">
        {[
          { href: '/rescue', t: 'Payment Rescue', d: 'Sent money? Step-by-step UK recovery routes.' },
          { href: '/inspect', t: 'Website Inspector', d: 'Break down a link safely, without visiting it.' },
          { href: '/learn', t: 'Learn the signs', d: 'Short, practical guides to common UK scams.' },
        ].map((x) => (
          <Link key={x.href} href={x.href} className="tile">
            <div className="card card-tight"><h3>{x.t}</h3><p className="muted small" style={{ margin: 0 }}>{x.d}</p></div>
          </Link>
        ))}
      </section>
    </div>
  );
}
