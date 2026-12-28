import type { ClusterCandidate } from './early-warning/cluster';
import type { Scenario } from './early-warning/scenarios';

/**
 * Optional server-side ranking via TypeSafe Jev (POST https://api.typesafe.ai/v1/systemone).
 *
 * Jev is used ONLY to prioritise early-warning scenarios and campaign
 * candidates for analysts and Scam Radar ordering. It never sets or changes a
 * verdict (Framework v2: the Safe Engine is the verdict authority), and the
 * deterministic order is always computed first and used when Jev is absent,
 * slow, or returns something unexpected. Only VERITY-authored scenario text is
 * sent: no user submissions, indicators or personal data.
 */
export const JEV_ENDPOINT = 'https://api.typesafe.ai/v1/systemone';

export interface JevOptions {
  apiKey?: string;
  /** Allow calling without a key when a trusted gateway injects auth (sandbox demo only). */
  allowKeyless?: boolean;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  model?: string;
}

export interface JevItem { id: string; text: string }

type JevAnswers = Record<string, { type?: string; noul?: number }>;

export class JevRanker {
  constructor(private readonly o: JevOptions) {}
  get enabled(): boolean {
    return Boolean(this.o.apiKey) || Boolean(this.o.allowKeyless);
  }
  /** Returns a 0..1 relevance score per item id, or null if Jev is unavailable. */
  async score(items: JevItem[], context: string, instruction: string): Promise<Map<string, number> | null> {
    if (!this.enabled || !items.length) return null;
    const questions: Record<string, { type: 'noul'; instructions: string }> = {};
    const keyFor = (i: number) => `item_${i}`;
    items.forEach((it, i) => { questions[keyFor(i)] = { type: 'noul', instructions: `${instruction}\nITEM: ${it.text.slice(0, 600)}` }; });
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.o.timeoutMs ?? 60_000);
    try {
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (this.o.apiKey) headers.authorization = `Bearer ${this.o.apiKey}`;
      const res = await (this.o.fetchImpl ?? fetch)(JEV_ENDPOINT, { method: 'POST', headers, body: JSON.stringify({ state: context.slice(0, 6000), model: this.o.model ?? 'jev-latest', questions }), signal: ctrl.signal });
      if (!res.ok) return null;
      const data = (await res.json()) as { answers?: JevAnswers };
      const out = new Map<string, number>();
      items.forEach((it, i) => {
        const v = data.answers?.[keyFor(i)]?.noul;
        if (typeof v === 'number' && v >= 0 && v <= 1) out.set(it.id, v);
      });
      return out.size === items.length ? out : null; // partial answers -> deterministic fallback
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}

export function scenarioPrompt(s: Scenario): string {
  return `${s.title}. Evidence: ${s.evidence.map((e) => e.detail).join('; ')}`;
}

/**
 * Ranks scenarios: deterministic score first; if Jev answers for every item the
 * final order blends Jev's score (60%) with the normalised deterministic score
 * (40%). Ties fall back to the deterministic order.
 */
export async function rankScenarios(scenarios: Scenario[], ranker: JevRanker | null, now: Date): Promise<Scenario[]> {
  const base = [...scenarios].sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  if (!ranker?.enabled || !base.length) return base.map((s) => ({ ...s, rankSource: 'deterministic', jevScore: null }));
  const context = `VERITY is a UK consumer fraud-protection service. Today is ${now.toISOString().slice(0, 10)}. Below are candidate scam SCENARIOS generated from public seasonal calendars, official advisories, phishing feeds and Certificate Transparency lookalike domains. They are for preparing consumers, not accusations.`;
  const scores = await ranker.score(base.map((s) => ({ id: s.id, text: scenarioPrompt(s) })), context, 'Score from 0 to 1 how important it is to warn UK consumers about this scenario in the next 2 to 4 weeks, considering how widespread, timely and harmful it is likely to be given the stated evidence.');
  if (!scores) return base.map((s) => ({ ...s, rankSource: 'deterministic', jevScore: null }));
  const max = Math.max(...base.map((s) => s.score), 1e-9);
  return base
    .map((s) => ({ ...s, jevScore: scores.get(s.id)!, rankSource: 'jev' as const, _blend: 0.6 * scores.get(s.id)! + 0.4 * (s.score / max) }))
    .sort((a, b) => b._blend - a._blend || b.score - a.score)
    .map(({ _blend, ...s }) => { void _blend; return s; });
}

export async function rankClusters(clusters: ClusterCandidate[], ranker: JevRanker | null): Promise<(ClusterCandidate & { jevScore: number | null })[]> {
  const base = [...clusters].sort((a, b) => b.members - a.members);
  if (!ranker?.enabled || !base.length) return base.map((c) => ({ ...c, jevScore: null }));
  const scores = await ranker.score(base.map((c) => ({ id: c.id, text: `${c.label}: ${c.members} indicators from ${c.sources.join(', ')}; ${c.reason}; first seen ${c.firstSeen}, last seen ${c.lastSeen}` })), 'Campaign candidates detected by VERITY from public phishing feeds and CT logs, for analyst review.', 'Score from 0 to 1 how urgently an analyst should review this candidate cluster.');
  if (!scores) return base.map((c) => ({ ...c, jevScore: null }));
  return base.map((c) => ({ ...c, jevScore: scores.get(c.id)! })).sort((a, b) => b.jevScore! - a.jevScore! || b.members - a.members);
}
