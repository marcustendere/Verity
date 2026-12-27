import { notFound, route } from '@/lib/api';

export const DELETE = route<{ id: string }>(async ({ repo }, { id }) => {
  if (!(await repo.revokeInvitation(id))) throw notFound('Invitation');
  await repo.audit('family.revoke_invitation', 'family_invitation', id, 'success');
  return { ok: true };
});
