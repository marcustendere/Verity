import 'server-only';
import { buildTrustGraph, CheckRequestSchema, findSimilarInHistory, type CheckRecord } from '@verity/core';
import { redactedPreview } from '@verity/security';
import { ApiError, enforceRateLimit, limiter, parseJson, type Ctx } from './api';
import { assessContent } from './services';
import { log } from './logger';

export function historyItems(checks: CheckRecord[]) {
  return checks.map((c) => ({
    id: c.id,
    text: c.redactedInput,
    domains: c.explanation.indicators?.domains ?? [],
    phones: c.explanation.indicators?.phones ?? [],
    emails: c.explanation.indicators?.emails ?? [],
    createdAt: c.createdAt,
    risky: ['suspicious', 'high_risk', 'confirmed_threat'].includes(c.verdict),
  }));
}

/**
 * Universal Scan (POST /api/v1/scan and legacy POST /api/check).
 * Fast path: deterministic engine + configured reputation providers with deadlines.
 * Only stores anything when the user explicitly consents AND their settings allow it.
 */
export async function performScan({ actor, repo, req }: Ctx) {
  enforceRateLimit(limiter('check', 20, 10), actor.userId);
  const body = await parseJson(req, CheckRequestSchema);
  if (body.incidentId && !(await repo.getIncident(body.incidentId))) throw new ApiError(404, 'not_found', 'Incident not found.');
  const started = performance.now();
  const settings = await repo.getSettings();
  const history = settings.storeChecks ? historyItems(await repo.listChecks(200)) : [];
  // Tenant-scoped similarity against the user's own stored checks (never other users').
  const preview = redactedPreview(body.content);
  const pre = await assessContent(body.inputType, body.content);
  const historyMatches = history.length
    ? findSimilarInHistory({ text: preview, domains: pre.indicators.domains, phones: pre.indicators.phones, emails: pre.indicators.emails }, history)
    : [];
  const assessment = historyMatches.length ? { ...pre, patterns: [...pre.patterns, ...historyMatches] } : pre;
  const store = body.consentToStore && settings.storeChecks;
  let checkId = `ephemeral-${assessment.assessmentId}`;
  if (store) {
    const rec = await repo.saveCheck({
      incidentId: body.incidentId ?? null,
      inputType: body.inputType,
      redactedInput: preview,
      verdict: assessment.verdict,
      status: assessment.status,
      confidence: assessment.confidence,
      severity: assessment.severity,
      explanation: assessment,
      retentionDays: settings.retentionDays,
    });
    checkId = rec.id;
    await repo.saveTrustGraph(checkId, buildTrustGraph(assessment));
    if (body.incidentId) await repo.addEvent(body.incidentId, 'check_linked', { checkId, verdict: assessment.verdict });
  }
  log('info', 'scan.completed', { inputType: body.inputType, verdict: assessment.verdict, status: assessment.status, findings: assessment.findings.length, ms: Math.round(performance.now() - started), stored: !!store });
  return { checkId, stored: !!store, ...assessment };
}
