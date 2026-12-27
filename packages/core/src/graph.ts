import { brandById } from './brands';
import type { Assessment } from './schemas';

/**
 * Ontology & Trust Graph (Framework v2 §5). Typed entities and relationships
 * with provenance, observation time, validity window, confidence and
 * verification status. Claims are not facts: a message CLAIMS_TO_REPRESENT a
 * brand; only a verified source can establish more.
 *
 * Persisted in PostgreSQL (supabase/migrations/*_trust_graph.sql) with the same
 * shape. User submissions stay tenant-scoped and are never auto-published.
 */
export const ENTITY_TYPES = [
  'account', 'organisation', 'domain', 'url', 'ip_observation', 'phone', 'email', 'payment_identifier', 'message', 'file',
  'campaign', 'tactic', 'source', 'evidence', 'assessment', 'incident',
] as const;
export type EntityType = (typeof ENTITY_TYPES)[number];

export const PREDICATES = [
  'CLAIMS_TO_REPRESENT', 'CONTAINS', 'SENT_FROM', 'REDIRECTS_TO', 'RESOLVES_TO', 'REQUESTS_PAYMENT', 'IMPERSONATES',
  'OBSERVED_WITH', 'ASSOCIATED_WITH', 'PART_OF_CAMPAIGN', 'SUPPORTED_BY', 'CONTRADICTED_BY', 'REPORTED_IN',
] as const;
export type Predicate = (typeof PREDICATES)[number];

export type Verification = 'unverified' | 'observed' | 'inferred' | 'verified' | 'contradicted';
export type AssertionClass = 'claim' | 'observation' | 'inference' | 'fact';

export interface GraphEntity {
  key: string; // stable within a graph: `${type}:${value}`
  type: EntityType;
  value: string; // display-safe (defanged) value
  label: string;
}

export interface GraphEdge {
  key: string;
  subject: string;
  predicate: Predicate;
  object: string;
  provenance: string; // source ID
  evidenceIds: string[];
  observedAt: string;
  validUntil: string | null;
  confidence: 'low' | 'medium' | 'high';
  verification: Verification;
  assertion: AssertionClass;
  note?: string;
}

export interface TrustGraph {
  entities: GraphEntity[];
  edges: GraphEdge[];
}

const DAY = 86_400_000;
const plusDays = (iso: string, d: number) => new Date(new Date(iso).getTime() + d * DAY).toISOString();

export function buildTrustGraph(a: Assessment, opts: { submissionLabel?: string } = {}): TrustGraph {
  const entities = new Map<string, GraphEntity>();
  const edges: GraphEdge[] = [];
  const ent = (type: EntityType, value: string, label = value) => {
    const key = `${type}:${value}`;
    if (!entities.has(key)) entities.set(key, { key, type, value, label });
    return key;
  };
  const edge = (e: Omit<GraphEdge, 'key'>) => {
    const key = `${e.subject}|${e.predicate}|${e.object}`;
    if (!edges.some((x) => x.key === key)) edges.push({ key, ...e });
  };
  const t = a.assessedAt;
  const assessment = ent('assessment', a.assessmentId, `Assessment (${a.verdict.replace(/_/g, ' ')})`);
  const message = ent('message', a.assessmentId, opts.submissionLabel ?? 'Your submission');
  const rules = 'src.verity.rules';
  const evFor = (signalPrefix: RegExp) => a.findings.filter((f) => signalPrefix.test(f.signalId)).flatMap((f) => f.evidenceIds);

  for (const u of a.indicators.urls) {
    const uk = ent('url', u);
    edge({ subject: message, predicate: 'CONTAINS', object: uk, provenance: rules, evidenceIds: a.evidence.filter((e) => e.value === u || u.includes(e.value.replace(/^hxxps?:\/\//, ''))).map((e) => e.evidenceId), observedAt: t, validUntil: null, confidence: 'high', verification: 'observed', assertion: 'observation' });
  }
  for (const d of a.indicators.domains) {
    const dk = ent('domain', d.replace(/\./g, '[.]'));
    for (const u of a.indicators.urls.filter((x) => x.includes(d.replace(/\./g, '[.]')))) {
      edge({ subject: `url:${u}`, predicate: 'ASSOCIATED_WITH', object: dk, provenance: rules, evidenceIds: [], observedAt: t, validUntil: null, confidence: 'high', verification: 'observed', assertion: 'observation', note: 'hosted on' });
    }
  }
  for (const p of a.indicators.phones) edge({ subject: message, predicate: 'CONTAINS', object: ent('phone', p), provenance: rules, evidenceIds: evFor(/^phone\./), observedAt: t, validUntil: null, confidence: 'high', verification: 'observed', assertion: 'observation' });
  for (const e of a.indicators.emails) edge({ subject: message, predicate: 'CONTAINS', object: ent('email', e), provenance: rules, evidenceIds: evFor(/^email\./), observedAt: t, validUntil: null, confidence: 'high', verification: 'observed', assertion: 'observation' });
  for (const h of a.indicators.paymentHandles) edge({ subject: message, predicate: 'REQUESTS_PAYMENT', object: ent('payment_identifier', h), provenance: rules, evidenceIds: evFor(/^payment\./), observedAt: t, validUntil: plusDays(t, 90), confidence: 'medium', verification: 'observed', assertion: 'observation' });

  for (const b of a.claimedBrands) {
    const brand = brandById(b);
    edge({ subject: message, predicate: 'CLAIMS_TO_REPRESENT', object: ent('organisation', b, brand?.name ?? b), provenance: rules, evidenceIds: [], observedAt: t, validUntil: null, confidence: 'medium', verification: 'unverified', assertion: 'claim', note: 'The content mentions this organisation. This is a claim, not proof it was sent by them.' });
  }
  for (const f of a.findings) {
    if (f.relatedBrand && f.signalId !== 'url.official_domain') {
      const brand = brandById(f.relatedBrand);
      const target = f.signalId.startsWith('email.') ? a.indicators.emails[0] : a.indicators.domains[0];
      if (target) {
        const subj = f.signalId.startsWith('email.') ? ent('email', target) : ent('domain', target.replace(/\./g, '[.]'));
        edge({ subject: subj, predicate: 'IMPERSONATES', object: ent('organisation', f.relatedBrand, brand?.name ?? f.relatedBrand), provenance: f.sourceIds[0]!, evidenceIds: f.evidenceIds, observedAt: f.observedAt, validUntil: plusDays(f.observedAt, 30), confidence: f.confidence, verification: 'inferred', assertion: 'inference', note: f.title });
      }
    }
    if (f.signalId === 'url.official_domain' && f.relatedBrand) {
      const brand = brandById(f.relatedBrand);
      const d = a.indicators.domains[0];
      if (d) edge({ subject: ent('domain', d.replace(/\./g, '[.]')), predicate: 'ASSOCIATED_WITH', object: ent('organisation', f.relatedBrand, brand?.name ?? f.relatedBrand), provenance: f.sourceIds[0]!, evidenceIds: f.evidenceIds, observedAt: f.observedAt, validUntil: plusDays(f.observedAt, 90), confidence: 'medium', verification: 'observed', assertion: 'observation', note: "Domain appears on VERITY's reference list of official domains." });
    }
    const evKey = ent('evidence', f.evidenceIds[0]!, f.title);
    const contradicting = (f.signalId === 'url.official_domain' || f.signalId === 'provider.clean') && a.contradictions.length > 0;
    edge({ subject: assessment, predicate: contradicting ? 'CONTRADICTED_BY' : 'SUPPORTED_BY', object: evKey, provenance: f.sourceIds[0]!, evidenceIds: f.evidenceIds, observedAt: f.observedAt, validUntil: f.expiresAt, confidence: f.confidence, verification: f.assertion === 'verified' ? 'verified' : f.assertion === 'inference' ? 'inferred' : 'observed', assertion: f.assertion === 'verified' ? 'fact' : f.assertion === 'inference' ? 'inference' : 'observation' });
  }
  for (const p of a.patterns.filter((x) => x.source === 'pattern_library')) {
    edge({ subject: message, predicate: 'ASSOCIATED_WITH', object: ent('tactic', p.patternId, p.name), provenance: 'src.verity.patterns', evidenceIds: [], observedAt: t, validUntil: plusDays(t, 30), confidence: 'low', verification: 'inferred', assertion: 'inference', note: p.explanation });
  }
  return { entities: [...entities.values()], edges };
}

/** Temporal filter: relationships whose validity window has passed must not influence current views. */
export function currentEdges(edges: GraphEdge[], now = new Date()): GraphEdge[] {
  return edges.filter((e) => !e.validUntil || new Date(e.validUntil) > now);
}
