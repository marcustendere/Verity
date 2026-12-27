import Link from 'next/link';
import { notFound } from 'next/navigation';
import { RESCUE_GUIDES, rescueGuide, rescueSources, resource } from '@verity/core';

export function generateStaticParams() {
  return RESCUE_GUIDES.map((g) => ({ slug: g.slug }));
}

export default async function RescueGuidePage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const g = rescueGuide(slug);
  if (!g) notFound();
  return (
    <article className="stack" style={{ maxWidth: 820 }}>
      <p className="small"><Link href="/rescue">← Payment Rescue</Link></p>
      <header className="page-head">
        <h1>{g.title}</h1>
        <p className="lead">{g.summary}</p>
      </header>
      <div className="alert alert-warning"><strong>Time matters.</strong> {g.timeCritical}</div>
      <section className="card">
        <h2>Steps</h2>
        <ol className="actions-list">
          {g.steps.map((s, i) => {
            const r = s.resourceId ? resource(s.resourceId) : null;
            return (
              <li key={s.title} className={i === 0 ? 'priority-now' : undefined}>
                <strong>{s.title}</strong>
                <p style={{ margin: '4px 0' }}>{s.detail}</p>
                {r && (
                  <p className="small" style={{ margin: 0 }}>
                    {r.phone && <>Call <a className="kbd-number" href={`tel:${r.phone.replace(/\s/g, '')}`}>{r.phone}</a> · </>}
                    <a href={r.url} target="_blank" rel="noopener noreferrer">{r.name} ↗</a>
                  </p>
                )}
              </li>
            );
          })}
        </ol>
      </section>
      <div className="grid grid-2">
        <section className="card">
          <h2>Key facts</h2>
          <ul>{g.keyFacts.map((f) => <li key={f}>{f}</li>)}</ul>
        </section>
        <section className="card">
          <h2>Do not</h2>
          <ul>{g.doNot.map((f) => <li key={f}>{f}</li>)}</ul>
        </section>
      </div>
      <section className="card">
        <h2>Sources</h2>
        <ul className="small">
          {rescueSources(g).map((r) => (
            <li key={r.id}><a href={r.url} target="_blank" rel="noopener noreferrer">{r.name}</a> — {r.owner}. Checked {r.verifiedOn}.</li>
          ))}
        </ul>
        <p className="small muted" style={{ margin: 0 }}>Rules can change. Always follow your bank&apos;s instructions where they differ. Reimbursement is never guaranteed.</p>
      </section>
      <div className="row">
        <Link href="/caseworker?scenario=sent_money" className="btn btn-primary">Get a tailored plan</Link>
        <Link href="/incidents/new" className="btn btn-secondary">Record this as an incident</Link>
      </div>
    </article>
  );
}
