import { CreateIncidentSchema } from '@verity/core';
import { enforceRateLimit, limiter, parseJson, route } from '@/lib/api';

export const GET = route(async ({ repo }) => ({ incidents: await repo.listIncidents() }), { auth: 'create' });

export const POST = route(
  async ({ actor, repo, req }) => {
    enforceRateLimit(limiter('incident-create', 20, 5), actor.userId);
    const body = await parseJson(req, CreateIncidentSchema);
    const incident = await repo.createIncident(body);
    if (body.fromCheckId) await repo.linkCheck(incident.id, body.fromCheckId);
    await repo.audit('incident.create', 'incident', incident.id, 'success');
    return Response.json({ incident }, { status: 201 });
  },
  { auth: 'create' },
);
