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
