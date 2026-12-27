import { currentEdges } from '@verity/core';
import { notFound, route } from '@/lib/api';

export const GET = route<{ checkId: string }>(async ({ repo }, { checkId }) => {
  const graph = await repo.getTrustGraph(checkId);
  if (!graph) throw notFound('Trust graph');
  const current = currentEdges(graph.edges);
  return { entities: graph.entities, edges: current, expiredEdges: graph.edges.length - current.length };
});
