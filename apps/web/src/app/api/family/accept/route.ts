import { AcceptInvitationSchema } from '@verity/core';
import { ApiError, enforceRateLimit, limiter, parseJson, route } from '@/lib/api';

export const POST = route(
  async ({ actor, repo, req }) => {
    enforceRateLimit(limiter('family-accept', 10, 2), actor.userId);
    const body = await parseJson(req, AcceptInvitationSchema);
    const result = await repo.acceptInvitation(body.token);
    if (!result) {
      await repo.audit('family.accept_invitation', 'family_invitation', null, 'denied');
      throw new ApiError(410, 'invitation_invalid', 'This invitation is invalid, expired, already used or was sent by you.');
    }
    await repo.audit('family.accept_invitation', 'family_membership', result.membershipId, 'success');
    return { membershipId: result.membershipId };
  },
  { auth: 'create' },
);
