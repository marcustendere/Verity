import Link from 'next/link';
import { notFound } from 'next/navigation';
import { LEARN_ARTICLES, learnArticle, resource } from '@verity/core';

export function generateStaticParams() {
  return LEARN_ARTICLES.map((a) => ({ slug: a.slug }));
}

export default async function ArticlePage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const a = learnArticle(slug);
  if (!a) notFound();
  return (
    <article className="stack" style={{ maxWidth: 760 }}>
      <p className="small"><Link href="/learn">← Learning centre</Link></p>
      <header className="page-head">
        <h1>{a.title}</h1>
        <p className="lead">{a.summary}</p>
        <p className="small muted">{a.minutes} min read · last reviewed {a.reviewedOn}</p>
      </header>
      <section className="card">
        <h2>Example</h2>
        <blockquote style={{ margin: 0, paddingLeft: 12, borderLeft: '3px solid var(--c-slate300)' }}>{a.example}</blockquote>
      </section>
      <div className="grid grid-2">
        <section className="card"><h2>Warning signs</h2><ul>{a.signs.map((s) => <li key={s}>{s}</li>)}</ul></section>
        <section className="card"><h2>Checklist</h2><ul>{a.checklist.map((s) => <li key={s}>☐ {s}</li>)}</ul></section>
      </div>
      <section className="card">
        <h2>Sources</h2>
        <ul className="small">{a.sources.map((id) => { const r = resource(id); return <li key={id}><a href={r.url} target="_blank" rel="noopener noreferrer">{r.name}</a> — checked {r.verifiedOn}</li>; })}</ul>
      </section>
      <div className="row"><Link href="/check" className="btn btn-primary">Check a message</Link></div>
    </article>
  );
}
