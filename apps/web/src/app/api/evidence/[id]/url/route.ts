import { notFound, publicOrigin, route } from '@/lib/api';

/** Issues a short-lived (60 s) signed URL for one evidence file the caller owns. */
export const GET = route<{ id: string }>(async ({ repo, req }, { id }) => {
  const url = await repo.createEvidenceUrl(id, publicOrigin(req));
  if (!url) {
    await repo.audit('evidence.signed_url', 'evidence', id, 'denied');
    throw notFound('Evidence');
  }
  await repo.audit('evidence.signed_url', 'evidence', id, 'success');
  return { url, expiresInSeconds: 60 };
});
