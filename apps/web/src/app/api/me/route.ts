import { UpdateSettingsSchema } from '@verity/core';
import { ApiError, parseJson, route } from '@/lib/api';
import { clearDemoSession } from '@/lib/session';
import { dependencyStatus } from '@/lib/services';

export const GET = route(async ({ actor, repo }) => ({
  user: { id: actor.userId, mode: actor.mode, email: actor.email ?? null, isAdmin: actor.isAdmin },
  settings: await repo.getSettings(),
  audit: await repo.listAudit(30),
  capabilities: dependencyStatus(),
}), { auth: 'create' });

export const PATCH = route(async ({ repo, req }) => {
  const patch = await parseJson(req, UpdateSettingsSchema);
  const settings = await repo.updateSettings(patch);
  await repo.audit('settings.update', 'settings', null, 'success');
  return { settings };
});

export const DELETE = route(async ({ actor, repo, req }) => {
  const confirm = new URL(req.url).searchParams.get('confirm');
  if (confirm !== 'DELETE') throw new ApiError(422, 'confirmation_required', 'Type DELETE to confirm account deletion.');
  try {
    await repo.deleteAccount();
  } catch (e) {
    if (String((e as Error).message).includes('SUPABASE_SERVICE_ROLE_KEY')) throw new ApiError(501, 'not_configured', 'Account deletion is not configured on this server yet. Contact support.');
    throw e;
  }
  if (actor.mode === 'demo') await clearDemoSession();
  return { ok: true };
});
