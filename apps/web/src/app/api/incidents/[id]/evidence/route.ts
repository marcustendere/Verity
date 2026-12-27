import { LIMITS } from '@verity/core';
import { sha256Hex, validateUpload } from '@verity/security';
import { ApiError, enforceRateLimit, limiter, notFound, route } from '@/lib/api';

export const runtime = 'nodejs';

export const POST = route<{ id: string }>(
  async ({ actor, repo, req }, { id }) => {
    enforceRateLimit(limiter('upload', 10, 5), actor.userId);
    if (!(await repo.getIncident(id))) throw notFound('Incident');
    let form: FormData;
    try {
      form = await req.formData();
    } catch {
      throw new ApiError(400, 'invalid_form', 'Upload a file using the form.');
    }
    const file = form.get('file');
    if (!(file instanceof File)) throw new ApiError(422, 'validation_failed', 'Choose a file to upload.');
    const bytes = new Uint8Array(await file.arrayBuffer());
    const check = validateUpload(file.name, bytes, LIMITS.maxEvidenceBytes);
    if (!check.ok) {
      await repo.audit('evidence.upload', 'incident', id, 'denied');
      throw new ApiError(422, 'unsafe_upload', check.reason!);
    }
    if ((await repo.evidenceUsageBytes()) + bytes.length > LIMITS.maxEvidencePerUserBytes) {
      throw new ApiError(422, 'quota_exceeded', 'Your Evidence Vault is full (100 MB). Delete older files to make room.');
    }
    const evidenceItem = await repo.addEvidence(id, { fileName: file.name, mediaType: check.mediaType!, bytes, sha256: await sha256Hex(bytes) });
    if (!evidenceItem) throw notFound('Incident');
    await repo.audit('evidence.upload', 'evidence', evidenceItem.id, 'success');
    return Response.json({ evidenceItem }, { status: 201 });
  },
  { maxBodyBytes: LIMITS.maxEvidenceBytes + 64 * 1024 },
);
