import { notFound, route } from '@/lib/api';

/** Retrieve a stored assessment (check) with its enrichment status and Trust Graph. */
export const GET = route<{ id: string }>(async ({ repo }, { id }) => {
  const check = await repo.getCheck(id);
  if (!check) throw notFound('Assessment');
  return { checkId: check.id, createdAt: check.createdAt, incidentId: check.incidentId, inputType: check.inputType, redactedInput: check.redactedInput, assessment: check.explanation, trustGraph: await repo.getTrustGraph(id) };
});
