import { z } from 'zod';
import { ApiError, enforceRateLimit, limiter, parseJson, route } from '@/lib/api';

const Body = z.object({ token: z.string().min(20).max(200) });

/** Shows the invitee exactly what will be shared BEFORE they consent. Token is sent in the body, never the URL. */
export const POST = route(
  async ({ actor, repo, req }) => {
    enforceRateLimit(limiter('family-preview', 20, 5), actor.userId);
    const { token } = await parseJson(req, Body);
    const preview = await repo.previewInvitation(token);
    if (!preview) throw new ApiError(410, 'invitation_invalid', 'This invitation is invalid, expired or already used.');
    return { preview };
  },
  { auth: 'create' },
);
