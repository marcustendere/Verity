import Link from 'next/link';
import type { Metadata } from 'next';
import { RESCUE_GUIDES, resource } from '@verity/core';

export const metadata: Metadata = { title: 'Payment Rescue' };

export default function RescuePage() {
  const bank = resource('stopScams159');
  const rf = resource('reportFraud');
  return (
    <div className="stack">
      <header className="page-head">
        <h1>Payment Rescue</h1>
        <p className="lead">Sent money or shared details? Act quickly, calmly and through official routes. VERITY never contacts anyone for you and cannot guarantee recovery.</p>
      </header>
      <section className="card" style={{ borderColor: 'var(--c-teal600)' }}>
        <h2>First, if money has left your account</h2>
        <p>Call your bank now on <a className="kbd-number" href="tel:159">159</a> or the number on the back of your card. Never use a number from the scam message.</p>
        <p className="small muted" style={{ margin: 0 }}>Then report it: <a href={rf.url} target="_blank" rel="noopener noreferrer">Report Fraud</a> ({rf.phone}) in England, Wales and Northern Ireland, or Police Scotland on 101. 159 is run by <a href={bank.url} target="_blank" rel="noopener noreferrer">Stop Scams UK</a>.</p>
      </section>
      <div className="grid grid-2">
        {RESCUE_GUIDES.map((g) => (
          <Link key={g.slug} href={`/rescue/${g.slug}`} className="tile">
            <div className="card">
              <h2>{g.title}</h2>
              <p className="muted" style={{ margin: 0 }}>{g.summary}</p>
            </div>
          </Link>
        ))}
      </div>
      <section className="card row between">
        <span>Not sure which applies? Answer a few questions and get a plan tailored to what happened.</span>
        <Link href="/caseworker" className="btn btn-primary">Start the Caseworker</Link>
      </section>
    </div>
  );
}
