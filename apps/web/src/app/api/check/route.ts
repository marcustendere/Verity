import { CheckRequestSchema } from '@verity/core';
import { redactedPreview } from '@verity/security';
import { ApiError, enforceRateLimit, limiter, parseJson, route } from '@/lib/api';
import { assessContent } from '@/lib/services';

export const runtime = 'nodejs';

export const POST = route(
  async ({ actor, repo, req }) => {
    enforceRateLimit(limiter('check', 20, 10), actor.userId);
    const body = await parseJson(req, CheckRequestSchema);
    if (body.incidentId && !(await repo.getIncident(body.incidentId))) throw new ApiError(404, 'not_found', 'Incident not found.');
    const assessment = await assessContent(body.inputType, body.content);
    const settings = await repo.getSettings();
    const store = body.consentToStore && settings.storeChecks;
    let checkId = `ephemeral-${globalThis.crypto.randomUUID()}`;
    if (store) {
      const rec = await repo.saveCheck({
        incidentId: body.incidentId ?? null,
        inputType: body.inputType,
        redactedInput: redactedPreview(body.content),
        verdict: assessment.verdict,
        scoreBand: assessment.scoreBand,
        explanation: assessment,
        retentionDays: settings.retentionDays,
      });
      checkId = rec.id;
      if (body.incidentId) await repo.addEvent(body.incidentId, 'check_linked', { checkId, verdict: assessment.verdict });
    }
    return { checkId, stored: !!store, ...assessment };
  },
  { auth: 'create', maxBodyBytes: 100 * 1024 },
);
