import { LIMITS } from '@verity/core';
import { route } from '@/lib/api';

export const GET = route(async ({ repo }) => {
  const [evidence, incidents, settings] = await Promise.all([repo.listEvidence(), repo.listIncidents(), repo.getSettings()]);
  const titles = Object.fromEntries(incidents.map((i) => [i.id, i.title]));
  return {
    evidence: evidence.map((e) => ({ ...e, incidentTitle: titles[e.incidentId] ?? 'Incident' })),
    usageBytes: evidence.reduce((a, e) => a + e.fileSize, 0),
    quotaBytes: LIMITS.maxEvidencePerUserBytes,
    retentionDays: settings.retentionDays,
  };
}, { auth: 'create' });
