import { notFound, route } from '@/lib/api';
import { getPending } from '@/lib/pending';

/**
 * Enrichment status for a scan. Saved checks are read from the repository;
 * unsaved ("ephemeral-…") scans from a short-lived in-memory holder scoped to the same user.
 */
export const GET = route<{ id: string }>(async ({ repo, actor }, { id }) => {
  if (id.startsWith('ephemeral-')) {
    const p = getPending(id, actor.userId);
    if (!p) throw notFound('Scan');
    return { checkId: id, done: p.done, assessment: p.assessment };
  }
  const check = await repo.getCheck(id);
  if (!check) throw notFound('Scan');
  return { checkId: id, done: check.status !== 'provisional' || !check.explanation.limitations.some((l) => l.startsWith('Still checking:')), assessment: check.explanation };
});
