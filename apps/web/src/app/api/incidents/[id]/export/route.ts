import { incidentToMarkdown } from '@verity/core';
import { notFound, route } from '@/lib/api';

export const GET = route<{ id: string }>(async ({ repo, req }, { id }) => {
  const incident = await repo.getIncident(id);
  if (!incident) throw notFound('Incident');
  await repo.addEvent(id, 'exported', {});
  const [events, evidence, checks] = await Promise.all([repo.listEvents(id), repo.listEvidence(id), repo.listChecksForIncident(id)]);
  await repo.audit('incident.export', 'incident', id, 'success');
  const format = new URL(req.url).searchParams.get('format');
  const slug = incident.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40) || 'incident';
  if (format === 'json') {
    return new Response(JSON.stringify({ format: 'verity-incident-v1', exportedAt: new Date().toISOString(), incident, events, evidence, checks }, null, 2), {
      headers: { 'content-type': 'application/json; charset=utf-8', 'content-disposition': `attachment; filename="verity-${slug}.json"` },
    });
  }
  return new Response(incidentToMarkdown({ incident, events, evidence, checks }), {
    headers: { 'content-type': 'text/markdown; charset=utf-8', 'content-disposition': `attachment; filename="verity-${slug}.md"` },
  });
});
