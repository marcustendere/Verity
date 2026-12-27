import type { Metadata } from 'next';
import { POLICY_VERSION, RULESET_VERSION, VERDICT_COPY, type Verdict } from '@verity/core';

export const metadata: Metadata = { title: 'How VERITY works' };

export default function AboutPage() {
  return (
    <article className="stack" style={{ maxWidth: 780 }}>
      <header className="page-head"><h1>How VERITY works</h1><p className="lead">Evidence before confidence. Action over alarm.</p></header>
      <section className="card">
        <h2>Verdicts</h2>
        <dl>{(Object.keys(VERDICT_COPY) as Verdict[]).map((v) => <div key={v} style={{ marginBottom: 8 }}><dt><strong>{VERDICT_COPY[v].title}</strong></dt><dd style={{ margin: 0 }}>{VERDICT_COPY[v].short}</dd></div>)}</dl>
        <p className="small muted">We show confidence, potential impact and how fresh the evidence is separately. We never show a percentage chance of fraud: the risk index we use internally is a heuristic for sorting, not a probability.</p>
      </section>
      <section className="card">
        <h2>What we check</h2>
        <p>VERITY&apos;s deterministic rules (v{RULESET_VERSION}, policy v{POLICY_VERSION}) look at link structure and look-alike brand domains, pressure tactics, requests for codes, passwords, payments or remote access, phone number types, and resemblance to common scam patterns. Each finding shows its source, when it was observed and why it matters.</p>
        <p>We never open suspicious links or files. Optional reputation lookups and live website inspection only run when configured, and run server-side with strict safety limits.</p>
      </section>
      <section className="card">
        <h2>What we don&apos;t do</h2>
        <ul>
          <li>We don&apos;t contact your bank, move money or change your accounts.</li>
          <li>We don&apos;t monitor your messages in the background.</li>
          <li>We don&apos;t publish what you submit or share it with other users.</li>
          <li>We don&apos;t claim to catch every scam. New scams can look clean; genuine messages can occasionally look suspicious.</li>
        </ul>
      </section>
      <section className="card">
        <h2>Your privacy</h2>
        <p>Checks are only saved if you choose, as a redacted preview, and are deleted after your retention period. Evidence is private to you. You can export or delete everything from Settings.</p>
      </section>
    </article>
  );
}
