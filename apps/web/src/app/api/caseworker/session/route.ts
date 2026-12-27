import { z } from 'zod';
import { nextQuestion, progress, ScenarioSchema, startSession } from '@verity/core';
import { ApiError, enforceRateLimit, limiter, parseJson, route } from '@/lib/api';

const Body = z.object({ scenario: ScenarioSchema, incidentId: z.string().uuid().optional(), initialCheckId: z.string().max(80).optional() });

export const POST = route(
  async ({ actor, repo, req }) => {
    enforceRateLimit(limiter('caseworker', 30, 15), actor.userId);
    const body = await parseJson(req, Body);
    if (body.incidentId && !(await repo.getIncident(body.incidentId))) throw new ApiError(404, 'not_found', 'Incident not found.');
    const state = startSession({ sessionId: globalThis.crypto.randomUUID(), scenario: body.scenario, incidentId: body.incidentId ?? null, initialCheckId: body.initialCheckId?.startsWith('ephemeral-') ? null : (body.initialCheckId ?? null) });
    await repo.saveCaseworker(state, false);
    return { sessionId: state.sessionId, nextQuestion: nextQuestion(state), progress: progress(state) };
  },
  { auth: 'create' },
);
