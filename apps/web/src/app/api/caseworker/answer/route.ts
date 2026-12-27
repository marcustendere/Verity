import { z } from 'zod';
import { answerQuestion, buildActionPlan, CaseworkerAnswerSchema, CaseworkerError, nextQuestion, progress } from '@verity/core';
import { ApiError, parseJson, route } from '@/lib/api';

const Body = z.object({ sessionId: z.string().uuid(), answer: CaseworkerAnswerSchema });

export const POST = route(async ({ repo, req }) => {
  const body = await parseJson(req, Body);
  const state = await repo.getCaseworker(body.sessionId);
  if (!state) throw new ApiError(404, 'not_found', 'This caseworker session has expired. Please start again.');
  let next;
  try {
    next = answerQuestion(state, body.answer);
  } catch (e) {
    if (e instanceof CaseworkerError) throw new ApiError(422, 'invalid_answer', e.message);
    throw e;
  }
  const q = nextQuestion(next);
  const completed = q === null;
  await repo.saveCaseworker(next, completed);
  if (!completed) return { nextQuestion: q, progress: progress(next), completed: false };
  const actionPlan = buildActionPlan(next);
  if (next.incidentId) await repo.addEvent(next.incidentId, 'caseworker_plan', { headline: actionPlan.headline, steps: actionPlan.steps.map((s) => s.title) });
  return { actionPlan, progress: progress(next), completed: true, answers: next.answers, scenario: next.scenario };
});
