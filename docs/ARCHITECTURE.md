# VERITY architecture

VERITY is a pnpm monorepo (TypeScript throughout).

```
apps/web            Next.js 16 App Router — UI + server route handlers (the only privileged tier)
apps/mobile         Expo SDK 58 / React Native 0.88 — on-device engine, caseworker, rescue, radar
packages/core       Domain types & Zod contracts, URL/domain analysis, extraction, versioned rules,
                    Safe Engine policy (v2), pattern intelligence, Trust Graph builder, Website
                    Inspector (static), caseworker state machine, Payment Rescue, learning, radar
packages/intelligence  Reputation provider adapters (Google Safe Browsing, demo blocklist), TTL cache,
                    outage handling, optional AI explainer, guarded live URL inspector + remote adapter
packages/security   Redaction, rate limiting, SSRF guard, upload sniffing, HMAC tokens, access rules
packages/ui         Design tokens (navy/teal/neutral) shared by web CSS variables and mobile styles
services/url-inspector  Reference ISOLATED worker for live URL inspection (not deployed; off by default)
supabase/           Migrations (RLS everywhere), seed data, rollback notes, CLI config
tests/              unit · integration (PGlite runs the real migrations) · eval · e2e (Playwright)
```

## Request flow (Universal Scan)

1. **Input gateway** — `POST /api/v1/scan`: Zod schema (`CheckRequestSchema`), 20 000-char cap,
   100 KB body cap, per-user token-bucket rate limit, same-origin check, correlation ID.
2. **Extraction** (`packages/core`) — URLs (incl. bare and defanged), domains via the Public Suffix
   List (`tldts`), punycode decoding, emails, UK phone types, payment handles.
3. **Enrichment** (`packages/intelligence`) — configured providers run concurrently with per-provider
   deadlines and a 15-min TTL cache; failures become `unavailable` observations → `provisional` status.
4. **Safe Engine** — deterministic rules (versioned `RULESET_VERSION`) produce signals; the policy
   (`POLICY_VERSION`) maps them to one of five verdicts and computes *separate* dimensions:
   confidence, severity (potential impact), source reliability, freshness, heuristic risk index
   (explicitly labelled `heuristic_index_not_probability`). Contradictions lower confidence.
5. **Pattern service** — lexical similarity against an *illustrative* pattern library (weak
   signals only), tenant-scoped similarity against the user's own history, candidate clustering.
6. **Explanation** — optional AI adapter may only rephrase the summary of structured findings;
   schema-validated, banned-content filter, deterministic fallback. AI never sets the verdict.
7. **Persistence** — only with explicit per-check consent *and* the user's setting: redacted
   preview + structured assessment (+ findings + Trust Graph in Supabase mode), expiring per retention.

## Verdict policy (v2.0.0)

| Verdict | Rule |
|---|---|
| `confirmed_threat` | A non-demo, authoritative provider lists an indicator as malicious and the listing is fresh |
| `high_risk` | A decisive signal (e.g. OTP request, safe-account request, remote-access install, homoglyph brand domain), or ≥2 strong, or strong + meaningful |
| `suspicious` | 1 strong, or ≥1 meaningful, or ≥2 weak |
| `no_known_threat` | Otherwise — always shown with "not proof of safety" |
| `unable_to_assess` | Unusable input (too short, unparseable URL/phone) — explicit abstention |

## Data layer

`Repository` interface (`apps/web/src/lib/repo/types.ts`) with two implementations:

- **SupabaseRepository** — uses the signed-in user's JWT so Postgres RLS enforces every read and
  write; evidence in a private Storage bucket with 60-second signed URLs; account deletion uses the
  service-role key server-side only.
- **MemoryRepository (LOCAL / DEMO)** — clearly labelled demo store that enforces the same ownership
  rules in code; demo auth is an HMAC-signed httpOnly cookie. Data is per-process (persisted to
  `.verity-demo/` only in development). Not for production.

## Trust Graph

`buildTrustGraph()` turns an assessment into typed entities and predicates (CLAIMS_TO_REPRESENT,
CONTAINS, IMPERSONATES, SUPPORTED_BY, CONTRADICTED_BY …) with provenance, observation time, validity
window, confidence, verification status and assertion class. Claims are never facts (enforced by a DB
constraint). Stored tenant-scoped in `entities` / `entity_relationships`; shared intelligence
(owner_id NULL) is service-role-write only and user-readable only when verified.

## Mobile

The Expo app runs the same `@verity/core` engine and caseworker on-device (works offline), keeps an
on-device history (AsyncStorage) and fetches radar from the web API when `EXPO_PUBLIC_WEB_URL` is set.
Incidents, evidence and family features are web-only in this version.
