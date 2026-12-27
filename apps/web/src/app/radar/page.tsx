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
