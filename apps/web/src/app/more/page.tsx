import Link from 'next/link';

const ITEMS = [
  { href: '/caseworker', t: 'Scam Caseworker', d: 'A tailored recovery plan based on what happened.' },
  { href: '/inspect', t: 'Website Inspector', d: 'Break down a link safely without visiting it.' },
  { href: '/checks', t: 'Your checks', d: 'Saved checks and possible repeat campaigns.' },
  { href: '/vault', t: 'Evidence Vault', d: 'Private screenshots and documents.' },
  { href: '/radar', t: 'Scam Radar', d: 'Dated, sourced UK advisories.' },
  { href: '/family', t: 'Family protection', d: 'Consent-based sharing with people you trust.' },
  { href: '/learn', t: 'Learning centre', d: 'Plain-English guides and checklists.' },
  { href: '/settings', t: 'Settings & privacy', d: 'Profile, retention, export and deletion.' },
  { href: '/about', t: 'How VERITY works', d: 'Verdicts, evidence, limitations and privacy.' },
];

export default function MorePage() {
  return (
    <div className="stack">
      <h1>More</h1>
      <div className="grid grid-2">
        {ITEMS.map((i) => (
          <Link key={i.href} href={i.href} className="tile"><div className="card card-tight"><h2 style={{ fontSize: '1.05rem' }}>{i.t}</h2><p className="muted small" style={{ margin: 0 }}>{i.d}</p></div></Link>
        ))}
      </div>
    </div>
  );
}
