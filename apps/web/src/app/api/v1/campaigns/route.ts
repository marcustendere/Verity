import { clusterCampaigns } from '@verity/core';
import { route } from '@/lib/api';
import { historyItems } from '@/lib/scan';

/** Candidate campaigns from the caller's OWN checks. Candidates are leads for review, not attribution. */
export const GET = route(async ({ repo }) => {
  const checks = await repo.listChecks(500);
  const candidates = clusterCampaigns(historyItems(checks));
  return { candidates, generatedAt: new Date().toISOString(), note: 'Groupings are based on shared indicators or near-identical wording in your own checks. They suggest a possible common campaign and never identify who is responsible.' };
}, { auth: 'create' });
