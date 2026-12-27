import { CreateFamilyGroupSchema } from '@verity/core';
import { parseJson, route } from '@/lib/api';

export const GET = route(async ({ repo }) => ({ family: await repo.getFamily() }), { auth: 'create' });

export const POST = route(async ({ repo, req }) => {
  const body = await parseJson(req, CreateFamilyGroupSchema);
  const group = await repo.createFamilyGroup(body.name);
  await repo.audit('family.create_group', 'family_group', group.id, 'success');
  return Response.json({ group }, { status: 201 });
});
