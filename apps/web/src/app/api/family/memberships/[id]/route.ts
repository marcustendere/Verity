import { notFound, route } from '@/lib/api';

/** Either the member or the group owner can end sharing at any time. */
export const DELETE = route<{ id: string }>(async ({ repo }, { id }) => {
  if (!(await repo.revokeMembership(id))) {
    await repo.audit('family.revoke_membership', 'family_membership', id, 'denied');
    throw notFound('Membership');
  }
  await repo.audit('family.revoke_membership', 'family_membership', id, 'success');
  return { ok: true };
});
