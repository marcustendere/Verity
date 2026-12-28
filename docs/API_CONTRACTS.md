# API contracts

All request/response schemas live in `packages/core/src/schemas.ts` (Zod) and are validated on the
server. Errors are always:

```json
{ "error": { "code": "validation_failed", "message": "…", "correlationId": "uuid", "fields": { "content": ["…"] } } }
```

Every response carries `x-correlation-id` and `cache-control: no-store`. No stack traces or provider
secrets are ever returned.

## v1 (Framework v2)

| Route | Purpose |
|---|---|
| `POST /api/v1/scan` | `{ inputType: text\|url\|phone\|email\|image, content, consentToStore?, incidentId? }` → Assessment + `{ checkId, stored }` |
| `GET /api/v1/assessments/:id` | Stored assessment + Trust Graph |
| `POST /api/v1/urls/inspect` | `{ url, live? }` → `{ static, live, assessment, liveAvailable }` (live only via isolated worker) |
| `GET/POST /api/v1/incidents`, `GET/PATCH/DELETE /api/v1/incidents/:id` | Incident CRUD + timeline bundle |
| `POST /api/v1/evidence` | multipart `incidentId`, `file` |
| `GET /api/v1/radar?region=GB&channel=` | `{ advisories, lastUpdated, includesDemo }` |
| `POST /api/v1/family/invitations` | `{ inviteeLabel, role, scopes[] }` → `{ invitation, inviteUrl }` (token in URL fragment) |
| `POST /api/v1/family/preview` | `{ token }` → what will be shared, before consent |
| `GET /api/v1/campaigns` | Candidate campaigns from the caller's own checks |
| `GET /api/v1/graph/:checkId` | Current (non-expired) Trust Graph edges |

### Assessment (abridged)

```json
{
  "assessmentId": "uuid", "status": "completed|provisional|unable_to_assess",
  "verdict": "no_known_threat|suspicious|high_risk|confirmed_threat|unable_to_assess",
  "riskScore": 0, "riskScoreLabel": "heuristic_index_not_probability",
  "confidence": "low|medium|high", "severity": "low|moderate|high|critical",
  "sourceReliability": "high|medium|low", "freshness": "current|ageing|stale",
  "summary": "…",
  "findings": [{ "findingId": "fd-1", "signalId": "url.brand_in_domain", "category": "impersonation",
    "title": "…", "description": "…", "strength": "strong", "evidenceIds": ["ev-1"], "sourceIds": ["src.verity.rules"],
    "confidence": "high", "reliability": "high", "freshness": "current", "observedAt": "…", "expiresAt": null,
    "ruleVersion": "rules@2026.12.1", "assertion": "observation|inference|allegation|verified", "relatedBrand": "royalmail" }],
  "evidence": [{ "evidenceId": "ev-1", "type": "url", "value": "royalmail-fee[.]com", "extractor": "url-extractor", "observedAt": "…" }],
  "sources": [{ "sourceId": "src.verity.rules", "name": "…", "kind": "rule_engine", "reliability": "medium", "version": "2026.12.1", "authoritative": false }],
  "contradictions": [], "patterns": [], "claimedBrands": ["royalmail"],
  "limitations": [], "checked": [], "notChecked": [], "recommendedActions": [{ "priority": 1, "title": "…", "description": "…", "officialUrl": "https://…", "phone": "159" }],
  "indicators": { "urls": [], "domains": [], "emails": [], "phones": [], "paymentHandles": [] },
  "engineVersions": { "policy": "2.0.0", "rules": "2026.12.1", "model": "none" }
}
```

## Other routes (v0, kept for compatibility)

`POST /api/check` (alias of v1 scan), `GET /api/checks`, `GET|DELETE /api/checks/:id`,
`POST /api/caseworker/session` `{ scenario, incidentId?, initialCheckId? }` → `{ sessionId, nextQuestion, progress }`,
`POST /api/caseworker/answer` `{ sessionId, answer: { questionId, value } }` → `{ nextQuestion? , actionPlan?, completed }`,
`GET /api/radar`, `POST /api/incidents/:id/events`, `POST /api/incidents/:id/evidence`,
`GET /api/incidents/:id/export?format=md|json`, `GET /api/evidence`, `DELETE /api/evidence/:id`,
`GET /api/evidence/:id/url` (60-s signed URL), `GET|POST /api/family`, `DELETE /api/family/invitations/:id`,
`POST /api/family/accept` `{ token, consent: true }`, `DELETE /api/family/memberships/:id`,
`GET|PATCH|DELETE /api/me` (`DELETE` requires `?confirm=DELETE`), `GET /api/me/export`,
`GET /api/dashboard`, `GET /api/health` → `{ status, version, rulesetVersion, mode, dependencies }`,
`GET /api/ops` (admin only).

## Events

`assessment.updated`, `intelligence.indicator.observed`, `campaign.candidate.created` have an
`outbox_events` table and schema in the v2 migration. `assessment.updated` is written in Supabase mode when a check is stored; the other two are not emitted yet and there is no consumer.
