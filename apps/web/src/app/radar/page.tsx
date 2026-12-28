'use client';

import { useCallback, useEffect, useState } from 'react';
import type { Advisory } from '@verity/core';
import { EmptyState, ErrorState, ExternalLink, PageHead, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

const CHANNELS = ['', 'sms', 'email', 'phone', 'web', 'social'] as const;
const CHANNEL_LABEL: Record<string, string> = { '': 'All', sms: 'Texts', email: 'Email', phone: 'Calls', web: 'Websites', social: 'Social media', any: 'Any channel', messaging: 'Messaging', post: 'Post' };
const QUALITY: Record<Advisory['sourceQuality'], { label: string; cls: string }> = {
  official: { label: 'Official source', cls: 'badge-official' },
  reputable: { label: 'Reputable source', cls: 'badge-weak' },
  unverified: { label: 'Unverified report', cls: 'badge-meaningful' },
  demo: { label: 'Demo data — not real', cls: 'badge-demo' },
};

interface IntelRadar {
  generatedAt: string;
  sources: { id: string; name: string; kind: string; usePolicy: string; attribution: string; lastUpdated: string | null; lastStatus: string }[];
  advisories: { id: string; sourceId: string; title: string; link: string; publishedAt: string | null; summary: string }[];
  scenarios: { id: string; title: string; advice: string; rankSource?: string; evidence: { kind: string; detail: string; ref: string | null }[] }[];
}

function LiveIntel() {
  const [d, setD] = useState<IntelRadar | null>(null);
  useEffect(() => { api<IntelRadar>('/api/intel/status').then(setD).catch(() => setD(null)); }, []);
  if (!d) return null;
  const name = (id: string) => d.sources.find((s) => s.id === id)?.name ?? id;
  const live = d.sources.filter((s) => s.kind === 'advisory_feed' || s.lastUpdated);
  return (
    <>
      <section className="card stack-sm" aria-labelledby="live-title">
        <h2 id="live-title">Latest official alerts</h2>
        <p className="small muted" style={{ margin: 0 }}>
          {live.map((s) => `${s.name}: ${s.lastUpdated ? `updated ${formatDate(s.lastUpdated)}` : 'not yet updated'}`).join(' · ')}
        </p>
        {d.advisories.length === 0 ? <p className="small muted">No recent alerts have been collected yet.</p> : (
          <ul className="list-plain">
            {d.advisories.slice(0, 8).map((a) => (
              <li key={a.id}>
                <ExternalLink href={a.link}>{a.title}</ExternalLink>
                <div className="small muted">{name(a.sourceId)}{a.publishedAt ? ` · ${formatDate(a.publishedAt, false)}` : ''} · {a.summary}</div>
              </li>
            ))}
          </ul>
        )}
        <p className="small muted" style={{ margin: 0 }}>Contains public sector information licensed under the Open Government Licence v3.0.</p>
      </section>
      {d.scenarios.length > 0 && (
        <section className="card stack-sm" aria-labelledby="scn-title">
          <h2 id="scn-title">Early warning: scenarios to watch for</h2>
          <p className="small muted" style={{ margin: 0 }}>These are scenarios, not predictions. They combine the time of year, official alerts, phishing feeds and newly registered look-alike websites. Use them to know what to look out for.</p>
          <ol className="stack-sm">
            {d.scenarios.slice(0, 6).map((s) => (
              <li key={s.id}>
                <strong>{s.title}</strong>
                <div className="small">{s.advice}</div>
                <details className="small muted"><summary>Why this is listed</summary><ul>{s.evidence.map((e) => <li key={e.detail}>{e.ref ? <a href={e.ref} target="_blank" rel="noopener noreferrer">{e.detail}</a> : e.detail}</li>)}</ul></details>
              </li>
            ))}
          </ol>
        </section>
      )}
    </>
  );
}

export default function RadarPage() {
  const [channel, setChannel] = useState('');
  const [data, setData] = useState<{ advisories: Advisory[]; lastUpdated: string | null; includesDemo: boolean } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    setError(null);
    setData(null);
    api<{ advisories: Advisory[]; lastUpdated: string | null; includesDemo: boolean }>(`/api/v1/radar?region=GB${channel ? `&channel=${channel}` : ''}`).then(setData).catch(setError);
  }, [channel]);
  useEffect(load, [load]);
  return (
    <div className="stack">
      <PageHead title="Scam Radar">Dated, sourced advisories for the UK. Each item shows where it came from and how reliable that source is.</PageHead>
      <LiveIntel />
      <div className="tabs" role="tablist" aria-label="Filter by channel">
        {CHANNELS.map((c) => <button key={c} type="button" role="tab" className="tab" aria-selected={channel === c} onClick={() => setChannel(c)}>{CHANNEL_LABEL[c]}</button>)}
      </div>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!data && !error && <Skeleton lines={5} />}
      {data && (
        <>
          <p className="small muted">Last retrieved {formatDate(data.lastUpdated)}. Official items summarise public guidance pages; they are not live incident feeds.{data.includesDemo ? ' Items marked “Demo data” are made-up examples for testing.' : ''}</p>
          {data.advisories.length === 0 ? (
            <div className="card"><EmptyState emoji="📡" title="No advisories for this channel" /></div>
          ) : (
            <div className="grid grid-2">
              {data.advisories.map((a) => (
                <article key={a.id} className="card stack-sm" aria-labelledby={`adv-${a.id}`}>
                  <div className="row">
                    <span className={`badge ${QUALITY[a.sourceQuality].cls}`}>{QUALITY[a.sourceQuality].label}</span>
                    <span className="badge">{CHANNEL_LABEL[a.channel]}</span>
                    {a.status !== 'active' && <span className="badge">{a.status.replace('_', ' ')}</span>}
                  </div>
                  <h2 id={`adv-${a.id}`} style={{ fontSize: '1.1rem' }}>{a.title}</h2>
                  <p>{a.body}</p>
                  {a.indicators.length > 0 && (
                    <>
                      <h3 className="small">Warning signs</h3>
                      <ul className="small">{a.indicators.map((x) => <li key={x}>{x}</li>)}</ul>
                    </>
                  )}
                  <p className="small muted" style={{ margin: 0 }}>
                    {a.sourceName}
                    {a.publishedAt ? ` · published ${formatDate(a.publishedAt, false)}` : ''} · retrieved {formatDate(a.retrievedAt, false)}
                    {a.expiresAt ? ` · expires ${formatDate(a.expiresAt, false)}` : ''}
                    {a.affectedBrand ? ` · brand: ${a.affectedBrand}` : ''}
                  </p>
                  {a.sourceUrl && <ExternalLink href={a.sourceUrl}>Read the source</ExternalLink>}
                </article>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
