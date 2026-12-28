import 'server-only';
import { lookup } from 'node:dns/promises';
import type { InputType } from '@verity/core';
import { DemoBlocklistProvider, DeterministicExplainer, FeedCacheProvider, GoogleSafeBrowsingProvider, OpenAICompatibleExplainer, runAssessment, runAssessmentStaged, type Explainer, type ReputationProvider } from '@verity/intelligence';
import { serverEnv } from './env';
import { currentIndex } from './intel';

const resolve = async (host: string) => (await lookup(host, { all: true })).map((a) => a.address);

export function configuredProviders(): ReputationProvider[] {
  const env = serverEnv();
  const providers: ReputationProvider[] = [];
  if (env.urlIntelligenceApiKey) providers.push(new GoogleSafeBrowsingProvider(env.urlIntelligenceApiKey, resolve));
  if (env.mode === 'demo') providers.push(new DemoBlocklistProvider());
  // Local hash index over ingested feeds: O(1), no network in the request path.
  if (currentIndex()?.size) providers.push(new FeedCacheProvider(currentIndex));
  return providers;
}

export function configuredExplainer(): Explainer {
  const env = serverEnv();
  if (env.aiApiKey && env.aiProvider === 'openai-compatible') {
    return new OpenAICompatibleExplainer({ apiKey: env.aiApiKey, baseUrl: env.aiBaseUrl, model: env.aiModel, resolve });
  }
  return new DeterministicExplainer();
}

export function assessContent(inputType: InputType, content: string) {
  return runAssessment(inputType, content, { providers: configuredProviders(), explainer: configuredExplainer() });
}

/** Low-latency path: local checks inline, remote enrichment awaited only up to the budget. */
export function assessContentStaged(inputType: InputType, content: string, historyMatches?: import('@verity/core').PatternMatch[]) {
  return runAssessmentStaged(inputType, content, { providers: configuredProviders(), explainer: configuredExplainer(), historyMatches, budgetMs: Number(process.env.VERITY_SCAN_BUDGET_MS ?? 250) });
}

export function dependencyStatus() {
  const env = serverEnv();
  return {
    dataStore: env.mode === 'supabase' ? 'supabase' : 'local-demo-memory',
    auth: env.mode === 'supabase' ? 'supabase-auth' : 'demo-signed-cookie',
    reputation: env.urlIntelligenceApiKey ? 'google-safe-browsing' : env.mode === 'demo' ? 'demo-blocklist-only' : 'not-configured',
    feedCache: currentIndex()?.size ? `local-index:${currentIndex()!.size}` : 'empty',
    ai: env.aiApiKey && env.aiProvider === 'openai-compatible' ? `openai-compatible:${env.aiModel}` : 'deterministic-only',
    accountDeletion: env.mode === 'demo' || env.supabaseServiceRoleKey ? 'available' : 'needs-service-role-key',
  };
}
