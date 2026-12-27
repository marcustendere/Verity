import type { FindingCategory, PatternMatch } from './schemas';

/**
 * Pattern Intelligence (Framework v2 §6): rules live in rules.ts; this module
 * adds fuzzy near-duplicate matching, a local lexical-vector similarity and
 * indicator-based clustering.
 *
 * Guardrails:
 * - Similarity is a lead, never proof of common origin or attribution.
 * - Pattern matches can add at most a WEAK signal; they never decide a verdict.
 * - The pattern library below is ILLUSTRATIVE text written by VERITY to
 *   describe well-known scam types. It is not observed threat intelligence.
 * - Semantic embeddings / pgvector are deferred; `lexical_vector` is a
 *   character n-gram cosine similarity and is labelled as such.
 */
export const PATTERN_LIBRARY_VERSION = '2026.12.1';

export interface LibraryPattern {
  id: string;
  name: string;
  category: FindingCategory;
  templates: string[];
}

export const PATTERN_LIBRARY: LibraryPattern[] = [
  { id: 'pat.parcel_fee', name: 'Parcel redelivery fee', category: 'payment_pressure', templates: ['your parcel is on hold due to an unpaid shipping fee pay now to rearrange delivery', 'we were unable to deliver your package please pay the redelivery charge at the link'] },
  { id: 'pat.tax_refund', name: 'Tax refund lure', category: 'credential_harvesting', templates: ['you are eligible for a tax refund verify your details to claim your refund', 'hmrc has calculated a tax rebate claim it before it expires'] },
  { id: 'pat.safe_account', name: 'Bank "safe account" call', category: 'payment_pressure', templates: ['your account has been compromised move your money to a safe account we have set up', 'this is the fraud team transfer your savings to a secure holding account do not tell staff'] },
  { id: 'pat.new_number', name: 'Family member "new number"', category: 'impersonation', templates: ['hi mum this is my new number i lost my phone can you help me pay a bill today', 'hey dad my phone broke this is my new number can you transfer money i will pay you back'] },
  { id: 'pat.otp_share', name: 'Security code request', category: 'credential_harvesting', templates: ['we sent you a code please reply with the code to verify your account', 'read me the six digit code you just received to cancel the transaction'] },
  { id: 'pat.account_suspended', name: 'Account suspension warning', category: 'credential_harvesting', templates: ['your account has been suspended log in to verify your identity within 24 hours', 'unusual activity detected confirm your details to restore access to your account'] },
  { id: 'pat.investment', name: 'Guaranteed-return investment', category: 'payment_pressure', templates: ['guaranteed returns every week join our trading group and deposit crypto to start', 'double your investment with our expert crypto mentor risk free profit'] },
  { id: 'pat.remote_support', name: 'Remote "tech support"', category: 'malware', templates: ['we detected a virus on your computer download anydesk so our engineer can fix it', 'your broadband will be disconnected install the support app and share your screen'] },
  { id: 'pat.gift_card_boss', name: 'Gift card request from a "boss"', category: 'payment_pressure', templates: ['i need you to buy gift cards for a client urgently and send me photos of the codes', 'are you available i need a favour please purchase apple gift cards and keep it confidential'] },
  { id: 'pat.prize', name: 'Prize or winnings', category: 'payment_pressure', templates: ['congratulations you have won a prize pay a small fee to claim your reward', 'you have been selected as a winner claim your cash prize by confirming your bank details'] },
];

/** Normalises text so that numbers, amounts, links and casing do not defeat matching. */
export function normaliseForMatch(text: string): string {
  return text
    .toLowerCase()
    .replace(/\b(?:https?:\/\/|www\.)\S+/g, ' url ')
    .replace(/£\s?\d[\d,.]*/g, ' amount ')
    .replace(/\d+/g, '0')
    .replace(/[^a-z0 ]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function wordShingles(text: string, size = 3): Set<string> {
  const words = normaliseForMatch(text).split(' ').filter(Boolean);
  const out = new Set<string>();
  if (words.length < size) {
    if (words.length) out.add(words.join(' '));
    return out;
  }
  for (let i = 0; i <= words.length - size; i++) out.add(words.slice(i, i + size).join(' '));
  return out;
}

export function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

/** Character trigram frequency vector — a local, dependency-free lexical similarity. */
export function lexicalVector(text: string): Map<string, number> {
  const s = ` ${normaliseForMatch(text)} `;
  const v = new Map<string, number>();
  for (let i = 0; i < s.length - 2; i++) {
    const g = s.slice(i, i + 3);
    v.set(g, (v.get(g) ?? 0) + 1);
  }
  return v;
}

export function cosine(a: Map<string, number>, b: Map<string, number>): number {
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (const [k, x] of a) {
    na += x * x;
    const y = b.get(k);
    if (y) dot += x * y;
  }
  for (const y of b.values()) nb += y * y;
  return na && nb ? dot / Math.sqrt(na * nb) : 0;
}

export const LIBRARY_MATCH_THRESHOLD = 0.55;

/** Compares text with VERITY's illustrative pattern library. */
export function matchPatternLibrary(text: string): PatternMatch[] {
  if (normaliseForMatch(text).split(' ').length < 6) return [];
  const v = lexicalVector(text);
  const out: PatternMatch[] = [];
  for (const p of PATTERN_LIBRARY) {
    const best = Math.max(...p.templates.map((t) => cosine(v, lexicalVector(t))));
    if (best >= LIBRARY_MATCH_THRESHOLD) {
      out.push({
        patternId: p.id,
        name: p.name,
        similarity: Math.round(best * 100) / 100,
        method: 'lexical_vector',
        source: 'pattern_library',
        explanation: `Wording resembles VERITY's description of the "${p.name}" scam type (lexical similarity ${Math.round(best * 100) / 100}). Resemblance is a lead, not proof.`,
      });
    }
  }
  return out.sort((a, b) => b.similarity - a.similarity).slice(0, 3);
}

export function patternCategory(id: string): FindingCategory {
  return PATTERN_LIBRARY.find((p) => p.id === id)?.category ?? 'other';
}

// ---------------- Own-history similarity & clustering ----------------

export interface PatternItem {
  id: string;
  text: string;
  domains: string[];
  phones: string[];
  emails: string[];
  createdAt: string;
  risky: boolean;
}

export const HISTORY_SIMILARITY_THRESHOLD = 0.6;

function sharedIndicators(a: PatternItem, b: Pick<PatternItem, 'domains' | 'phones' | 'emails'>): string[] {
  const s: string[] = [];
  for (const k of ['domains', 'phones', 'emails'] as const) for (const x of a[k]) if (b[k].includes(x)) s.push(x);
  return s;
}

/** Finds the user's own earlier checks that share indicators or near-identical wording (tenant-scoped). */
export function findSimilarInHistory(current: Omit<PatternItem, 'id' | 'createdAt' | 'risky'>, history: PatternItem[]): PatternMatch[] {
  const cv = lexicalVector(current.text);
  const out: PatternMatch[] = [];
  for (const h of history) {
    const shared = sharedIndicators(h, current);
    const sim = current.text.trim().length > 20 && h.text.trim().length > 20 ? cosine(cv, lexicalVector(h.text)) : 0;
    if (shared.length) {
      out.push({ patternId: h.id, name: 'Earlier check with the same indicator', similarity: 1, method: 'shared_indicator', source: 'own_history', explanation: `Shares ${shared.length} indicator${shared.length > 1 ? 's' : ''} with a check you ran on ${h.createdAt.slice(0, 10)}.` });
    } else if (sim >= HISTORY_SIMILARITY_THRESHOLD) {
      out.push({ patternId: h.id, name: 'Earlier check with similar wording', similarity: Math.round(sim * 100) / 100, method: 'fuzzy_text', source: 'own_history', explanation: `Wording is similar (${Math.round(sim * 100) / 100}) to a check you ran on ${h.createdAt.slice(0, 10)}. Similar wording does not prove the same sender.` });
    }
  }
  return out.sort((a, b) => b.similarity - a.similarity).slice(0, 5);
}

export interface CampaignCandidate {
  clusterId: string;
  memberIds: string[];
  sharedIndicators: string[];
  maxTextSimilarity: number;
  firstSeen: string;
  lastSeen: string;
  status: 'candidate';
  reason: string;
}

/**
 * Groups risky checks into CANDIDATE campaigns. Requires at least two members
 * and either a shared hard indicator or very high text similarity (≥ 0.8).
 * Weak clusters are suppressed. Candidates are for the user's review only and
 * are never published as alerts automatically.
 */
export function clusterCampaigns(items: PatternItem[]): CampaignCandidate[] {
  const risky = items.filter((i) => i.risky);
  const parent = new Map(risky.map((i) => [i.id, i.id]));
  const find = (x: string): string => (parent.get(x) === x ? x : find(parent.get(x)!));
  const edgeInfo = new Map<string, { shared: Set<string>; sim: number }>();
  const vecs = new Map(risky.map((i) => [i.id, lexicalVector(i.text)]));
  for (let a = 0; a < risky.length; a++) {
    for (let b = a + 1; b < risky.length; b++) {
      const A = risky[a]!;
      const B = risky[b]!;
      const shared = sharedIndicators(A, B);
      const sim = cosine(vecs.get(A.id)!, vecs.get(B.id)!);
      if (shared.length || sim >= 0.8) {
        parent.set(find(A.id), find(B.id));
        const key = `${A.id}|${B.id}`;
        edgeInfo.set(key, { shared: new Set(shared), sim });
      }
    }
  }
  const groups = new Map<string, PatternItem[]>();
  for (const i of risky) {
    const r = find(i.id);
    groups.set(r, [...(groups.get(r) ?? []), i]);
  }
  const out: CampaignCandidate[] = [];
  for (const [root, members] of groups) {
    if (members.length < 2) continue;
    const ids = new Set(members.map((m) => m.id));
    const shared = new Set<string>();
    let maxSim = 0;
    for (const [k, v] of edgeInfo) {
      const [x, y] = k.split('|');
      if (ids.has(x!) && ids.has(y!)) {
        v.shared.forEach((s) => shared.add(s));
        maxSim = Math.max(maxSim, v.sim);
      }
    }
    const dates = members.map((m) => m.createdAt).sort();
    out.push({
      clusterId: `cluster-${root.slice(0, 8)}`,
      memberIds: members.map((m) => m.id),
      sharedIndicators: [...shared],
      maxTextSimilarity: Math.round(maxSim * 100) / 100,
      firstSeen: dates[0]!,
      lastSeen: dates[dates.length - 1]!,
      status: 'candidate',
      reason: shared.size
        ? `${members.length} checks share ${shared.size} indicator${shared.size > 1 ? 's' : ''}. This suggests a possible common campaign; it does not identify who is behind it.`
        : `${members.length} checks have near-identical wording. This may be a reused template; it does not prove a common sender.`,
    });
  }
  return out;
}
