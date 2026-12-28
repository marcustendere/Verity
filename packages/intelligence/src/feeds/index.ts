export * from './types';
export * from './hash';
export * from './http';
export * from './xml';
export * from './sources';
export * from './normalise';
export * from './store';
export * from './supabase-store';
export * from './indicator-index';
export * from './adapters/phishstats';
export * from './adapters/phishtank';
export * from './adapters/abusech';
export * from './adapters/fca-warnings';
export * from './adapters/advisories';
export * from './adapters/companies-house';
import { PhishStatsAdapter } from './adapters/phishstats';
import { PhishTankAdapter } from './adapters/phishtank';
import { ThreatFoxAdapter, UrlhausAdapter } from './adapters/abusech';
import { FcaWarningsAdapter } from './adapters/fca-warnings';
import { GovUkAdvisoryAdapter, NcscAdvisoryAdapter } from './adapters/advisories';
import type { FeedAdapter } from './types';

export type RefreshSchedule = 'fast' | 'hourly' | 'bihourly' | 'all';

/** Adapters per schedule tier, matching each source's minimum interval. */
export function adaptersFor(schedule: RefreshSchedule): FeedAdapter[] {
  const fast = [new UrlhausAdapter(), new ThreatFoxAdapter()];
  const hourly = [new PhishTankAdapter(), new FcaWarningsAdapter(), new GovUkAdvisoryAdapter(), new NcscAdvisoryAdapter()];
  const bihourly = [new PhishStatsAdapter()];
  if (schedule === 'fast') return fast;
  if (schedule === 'hourly') return hourly;
  if (schedule === 'bihourly') return bihourly;
  return [...fast, ...hourly, ...bihourly];
}
