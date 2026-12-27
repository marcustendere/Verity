import Link from 'next/link';
import type { Metadata } from 'next';
import { LEARN_ARTICLES } from '@verity/core';

export const metadata: Metadata = { title: 'Learn' };

export default function LearnPage() {
  return (
    <div className="stack">
      <header className="page-head">
        <h1>Learning centre</h1>
        <p className="lead">Short, practical guides to the scams people in the UK see most. No scare stories — just the signs and what to do.</p>
      </header>
      <div className="grid grid-2">
        {LEARN_ARTICLES.map((a) => (
          <Link key={a.slug} href={`/learn/${a.slug}`} className="tile">
            <div className="card">
              <p className="small muted" style={{ marginBottom: 4 }}>{a.minutes} min read · reviewed {a.reviewedOn}</p>
              <h2>{a.title}</h2>
              <p className="muted" style={{ margin: 0 }}>{a.summary}</p>
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
