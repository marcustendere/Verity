import { assess, type Assessment, type InputType } from '@verity/core';
import type { Explainer } from './ai';
import { queryProviders, type ReputationProvider, TtlCache } from './providers';

const sharedCache = new TtlCache<import('@verity/core').ProviderObservation[]>(15 * 60_000);

/**
 * Full assessment pipeline (docs/ARCHITECTURE.md §Assessment):
 * 1. deterministic first pass to extract indicators
 * 2. reputation providers (server-side, with timeouts, TTL cache and outage handling)
 * 3. deterministic final assessment including provider observations
 * 4. optional AI rephrasing of the summary only
 */
export async function runAssessment(
  inputType: InputType,
  content: string,
  deps: { providers?: ReputationProvider[]; explainer?: Explainer; now?: Date; historyMatches?: import('@verity/core').PatternMatch[] } = {},
): Promise<Assessment> {
  const providers = deps.providers ?? [];
  const first = assess(inputType, content, { now: deps.now, historyMatches: deps.historyMatches, providersConfigured: providers.filter((p) => !p.isDemo).map((p) => p.name) });
  let observations: import('@verity/core').ProviderObservation[] = [];
  if (providers.length && (first.indicators.urls.length || first.indicators.domains.length)) {
    observations = await queryProviders(providers, { urls: first.indicators.urls, domains: first.indicators.domains }, sharedCache);
  }
  const final = observations.length
    ? assess(inputType, content, { now: deps.now, historyMatches: deps.historyMatches, assessmentId: first.assessmentId, observations, providersConfigured: providers.filter((p) => !p.isDemo).map((p) => p.name) })
    : first;
  if (deps.explainer) {
    const { summary, source } = await deps.explainer.explain(final);
    return { ...final, summary, explanationSource: source };
  }
  return final;
}

export interface StagedAssessment {
  /** Returned to the user immediately (status 'provisional' when remote checks are still running). */
  first: Assessment;
  /** Resolves with the enriched result; equals `first` when nothing was pending. */
  final: Promise<Assessment>;
  pending: string[];
  timings: { fastPathMs: number };
}

/**
 * Low-latency staged assessment (docs/ARCHITECTURE.md §Latency):
 * - deterministic engine + LOCAL providers (in-memory hash index, no network) always run inline;
 * - REMOTE providers start in parallel with their own timeouts, and are awaited only up to `budgetMs`;
 * - if any remote provider is still running at the budget, the user gets a PROVISIONAL result at once
 *   and `final` resolves later with the enriched assessment (same assessmentId) for the caller to persist.
 */
export async function runAssessmentStaged(
  inputType: InputType,
  content: string,
  deps: { providers?: ReputationProvider[]; explainer?: Explainer; now?: Date; historyMatches?: import('@verity/core').PatternMatch[]; budgetMs?: number; remoteTimeoutMs?: number } = {},
): Promise<StagedAssessment> {
  const t0 = performance.now();
  const providers = deps.providers ?? [];
  const local = providers.filter((p) => p.local);
  const remote = providers.filter((p) => !p.local);
  const configured = providers.filter((p) => !p.isDemo).map((p) => p.name);
  const base = assess(inputType, content, { now: deps.now, historyMatches: deps.historyMatches, providersConfigured: configured });
  const ind = { urls: base.indicators.urls, domains: base.indicators.domains, emails: base.indicators.emails, phones: base.indicators.phones };
  const hasIndicators = ind.urls.length + ind.domains.length + ind.emails.length + ind.phones.length > 0;
  const localObs = hasIndicators && local.length ? await queryProviders(local, ind, undefined, 50) : [];
  const explain = async (a: Assessment) => {
    if (!deps.explainer) return a;
    const { summary, source } = await deps.explainer.explain(a);
    return { ...a, summary, explanationSource: source };
  };
  const build = (obs: import('@verity/core').ProviderObservation[], pending: boolean) =>
    assess(inputType, content, { now: deps.now, historyMatches: deps.historyMatches, assessmentId: base.assessmentId, observations: obs, providersConfigured: configured, enrichmentPending: pending });
  const budget = deps.budgetMs ?? 250;
  /** AI rephrasing (if configured) may only delay the response up to the budget; otherwise it lands with `final`. */
  const explainWithin = async (a: Assessment): Promise<{ first: Assessment; final: Promise<Assessment>; late: boolean }> => {
    if (!deps.explainer) return { first: a, final: Promise.resolve(a), late: false };
    const p = explain(a).catch(() => a);
    const r = await Promise.race([p, new Promise<null>((res) => setTimeout(() => res(null), budget))]);
    return r ? { first: r, final: Promise.resolve(r), late: false } : { first: a, final: p, late: true };
  };
  if (!hasIndicators || !remote.length) {
    const e = await explainWithin(localObs.length ? build(localObs, false) : base);
    return { first: e.first, final: e.final, pending: e.late ? ['explanation'] : [], timings: { fastPathMs: performance.now() - t0 } };
  }
  const remoteDone = queryProviders(remote, ind, sharedCache, deps.remoteTimeoutMs ?? 4000);
  const raced = await Promise.race([remoteDone, new Promise<null>((r) => setTimeout(() => r(null), budget))]);
  if (raced) {
    const e = await explainWithin(build([...localObs, ...raced], false));
    return { first: e.first, final: e.final, pending: e.late ? ['explanation'] : [], timings: { fastPathMs: performance.now() - t0 } };
  }
  const first = build(localObs, true);
  const pending = remote.map((p) => p.name);
  first.limitations = [`Still checking: ${pending.join(', ')}. This result will update automatically.`, ...first.limitations];
  const final = remoteDone.then((obs) => explain(build([...localObs, ...obs], false)));
  // Explanation for the provisional result stays deterministic to keep the fast path fast.
  return { first, final, pending, timings: { fastPathMs: performance.now() - t0 } };
}
