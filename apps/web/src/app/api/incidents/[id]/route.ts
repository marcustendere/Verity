import { UpdateIncidentSchema } from '@verity/core';
import { notFound, parseJson, route } from '@/lib/api';

export const GET = route<{ id: string }>(async ({ repo }, { id }) => {
  const incident = await repo.getIncident(id);
  if (!incident) throw notFound('Incident');
  const [events, evidence, checks] = await Promise.all([repo.listEvents(id), repo.listEvidence(id), repo.listChecksForIncident(id)]);
  return { incident, events, evidence, checks };
});

export const PATCH = route<{ id: string }>(async ({ repo, req }, { id }) => {
  const patch = await parseJson(req, UpdateIncidentSchema);
  const incident = await repo.updateIncident(id, patch);
  if (!incident) throw notFound('Incident');
  return { incident };
});

export const DELETE = route<{ id: string }>(async ({ repo }, { id }) => {
  if (!(await repo.deleteIncident(id))) {
    await repo.audit('incident.delete', 'incident', id, 'denied');
    throw notFound('Incident');
  }
  await repo.audit('incident.delete', 'incident', id, 'success');
  return { ok: true };
});
