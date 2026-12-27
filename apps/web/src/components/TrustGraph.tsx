'use client';

import { currentEdges, type TrustGraph } from '@verity/core';
import { formatDate } from '@/lib/client';

const VERIFICATION_LABEL = { unverified: 'Claim — not verified', observed: 'Observed', inferred: 'Inferred by VERITY', verified: 'Verified by source', contradicted: 'Contradicted' } as const;
const PREDICATE_LABEL: Record<string, string> = {
  CLAIMS_TO_REPRESENT: 'claims to represent', CONTAINS: 'contains', SENT_FROM: 'was sent from', REDIRECTS_TO: 'redirects to', RESOLVES_TO: 'resolves to',
  REQUESTS_PAYMENT: 'requests payment via', IMPERSONATES: 'appears to impersonate', OBSERVED_WITH: 'was seen with', ASSOCIATED_WITH: 'is associated with',
  PART_OF_CAMPAIGN: 'may be part of', SUPPORTED_BY: 'is supported by', CONTRADICTED_BY: 'is contradicted by', REPORTED_IN: 'was reported in',
};

/** Accessible list rendering of the Trust Graph: who/what is connected, how we know, and how sure we are. */
export function TrustGraphView({ graph }: { graph: TrustGraph }) {
  const label = new Map(graph.entities.map((e) => [e.key, `${e.label}`]));
  const type = new Map(graph.entities.map((e) => [e.key, e.type]));
  const edges = currentEdges(graph.edges).filter((e) => e.predicate !== 'SUPPORTED_BY');
  return (
    <section className="card" aria-labelledby="graph-title">
      <h2 id="graph-title">Trust graph</h2>
      <p className="muted small">How the pieces connect. Claims are shown as claims; inferences are VERITY&apos;s reasoning, not proof.</p>
      {edges.length === 0 ? (
        <p className="muted">No relationships to show.</p>
      ) : (
        <ul className="list-plain">
          {edges.map((e) => (
            <li key={e.key}>
              <span className="badge">{type.get(e.subject)}</span> <strong>{label.get(e.subject)}</strong> {PREDICATE_LABEL[e.predicate] ?? e.predicate} <span className="badge">{type.get(e.object)}</span> <strong>{label.get(e.object)}</strong>
              <div className="small muted">
                {VERIFICATION_LABEL[e.verification]} · confidence {e.confidence} · source {e.provenance} · observed {formatDate(e.observedAt)}
                {e.validUntil ? ` · valid until ${formatDate(e.validUntil, false)}` : ''}
                {e.note ? ` — ${e.note}` : ''}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
