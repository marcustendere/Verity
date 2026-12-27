import { notFound, route } from '@/lib/api';

export const GET = route<{ id: string }>(async ({ repo }, { id }) => {
  const check = await repo.getCheck(id);
  if (!check) throw notFound('Check');
  return { check };
});

export const DELETE = route<{ id: string }>(async ({ repo }, { id }) => {
  if (!(await repo.deleteCheck(id))) throw notFound('Check');
  await repo.audit('check.delete', 'check', id, 'success');
  return { ok: true };
});
