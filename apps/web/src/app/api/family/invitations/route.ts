import { CreateInvitationSchema } from '@verity/core';
import { ApiError, enforceRateLimit, limiter, parseJson, publicOrigin, route } from '@/lib/api';

export const POST = route(async ({ actor, repo, req }) => {
  enforceRateLimit(limiter('family-invite', 10, 2), actor.userId);
  const body = await parseJson(req, CreateInvitationSchema);
  const result = await repo.createInvitation(body);
  if (!result) throw new ApiError(409, 'no_group', 'Create your family group first.');
  await repo.audit('family.invite', 'family_invitation', result.invitation.id, 'success');
  const origin = publicOrigin(req);
  // The token is placed in the URL fragment so it is never sent to servers or logs.
  return Response.json({ invitation: result.invitation, inviteUrl: `${origin}/family/join#${result.token}` }, { status: 201 });
});
