import { AddIncidentEventSchema } from '@verity/core';
import { notFound, parseJson, route } from '@/lib/api';

export const POST = route<{ id: string }>(async ({ repo, req }, { id }) => {
  const body = await parseJson(req, AddIncidentEventSchema);
  const event = await repo.addEvent(id, body.eventType, { text: body.text });
  if (!event) throw notFound('Incident');
  return Response.json({ event }, { status: 201 });
});
