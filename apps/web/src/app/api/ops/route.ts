import { RULESET_VERSION, OFFICIAL_RESOURCES, radarAdvisories } from '@verity/core';
import { route } from '@/lib/api';
import { serverEnv } from '@/lib/env';
import { dependencyStatus } from '@/lib/services';

/** Restricted operations diagnostics. Admin role is separate from normal users. */
export const GET = route(async ({ repo }) => {
  const env = serverEnv();
  await repo.audit('ops.view', 'ops', null, 'success');
  return {
    rulesetVersion: RULESET_VERSION,
    mode: env.mode,
    dependencies: dependencyStatus(),
    warnings: [
      ...(env.usingFallbackSecret ? ['VERITY_SESSION_SECRET is not set; using the development fallback secret.'] : []),
      ...(env.mode === 'demo' && env.isProduction ? ['Running demo mode in production: data is per-instance and temporary.'] : []),
    ],
    sourceReview: Object.values(OFFICIAL_RESOURCES).map((r) => ({ id: r.id, name: r.name, url: r.url, verifiedOn: r.verifiedOn })),
    advisories: radarAdvisories({ includeDemo: true }).map((a) => ({ id: a.id, title: a.title, sourceQuality: a.sourceQuality, status: a.status, isDemo: a.isDemo })),
  };
}, { admin: true });
