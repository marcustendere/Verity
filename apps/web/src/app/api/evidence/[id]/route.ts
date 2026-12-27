import { notFound, route } from '@/lib/api';

export const DELETE = route<{ id: string }>(async ({ repo }, { id }) => {
  const item = await repo.deleteEvidence(id);
  if (!item) {
    await repo.audit('evidence.delete', 'evidence', id, 'denied');
    throw notFound('Evidence');
  }
  await repo.audit('evidence.delete', 'evidence', id, 'success');
  return { ok: true };
});
