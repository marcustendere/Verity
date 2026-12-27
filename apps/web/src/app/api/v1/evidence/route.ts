import { LIMITS } from '@verity/core';
import { sha256Hex, validateUpload } from '@verity/security';
import { ApiError, enforceRateLimit, limiter, notFound, route } from '@/lib/api';

export const runtime = 'nodejs';

/** v1 evidence upload: multipart with `incidentId` and `file`. Validated by size, extension and content. */
export const POST = route(
  async ({ actor, repo, req }) => {
    enforceRateLimit(limiter('upload', 10, 5), actor.userId);
    const form = await req.formData().catch(() => null);
    if (!form) throw new ApiError(400, 'invalid_form', 'Upload a file using the form.');
    const incidentId = String(form.get('incidentId') ?? '');
    const file = form.get('file');
    if (!(file instanceof File)) throw new ApiError(422, 'validation_failed', 'Choose a file to upload.');
    if (!(await repo.getIncident(incidentId))) throw notFound('Incident');
    const bytes = new Uint8Array(await file.arrayBuffer());
    const check = validateUpload(file.name, bytes, LIMITS.maxEvidenceBytes);
    if (!check.ok) throw new ApiError(422, 'unsafe_upload', check.reason!);
    const evidenceItem = await repo.addEvidence(incidentId, { fileName: file.name, mediaType: check.mediaType!, bytes, sha256: await sha256Hex(bytes) });
    if (!evidenceItem) throw notFound('Incident');
    await repo.audit('evidence.upload', 'evidence', evidenceItem.id, 'success');
    return Response.json({ evidenceItem }, { status: 201 });
  },
  { maxBodyBytes: LIMITS.maxEvidenceBytes + 64 * 1024 },
);
