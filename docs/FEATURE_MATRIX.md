# Feature matrix

Legend: **Implemented** = works end-to-end locally with tests · **Partial** = works with stated gaps ·
**Adapter only** = code + tests, needs credentials/infra · **Deferred** = not built.

## v1 brief

| Feature | Status | Notes |
|---|---|---|
| Home dashboard + onboarding + empty states | Implemented | e2e |
| Universal checker (text/URL/phone/email/QR) | Implemented | QR decoded on-device (jsQR); OCR deferred |
| Explainable assessment | Implemented | Findings with evidence/source/time/reliability; checked / not checked |
| Guided Caseworker | Implemented | Deterministic state machine; region-aware reporting |
| Payment Rescue (UK) | Implemented | Bank transfer/APP, card, crypto, account takeover, identity; verified sources |
| Scam Radar | Partial | Official guidance summaries + labelled demo items; no live feed ingestion |
| Incident workspace + timeline + export | Implemented | Markdown + JSON export |
| Evidence Vault | Implemented | Private, content-sniffed, 60-s signed URLs; AV scanning deferred |
| Family Protection | Implemented | Invite → preview → consent → counts-only sharing → revoke; audited |
| Identity & account security | Partial | Supabase Auth email link + sign-out; MFA via Supabase settings; no device list UI |
| Learning centre | Implemented | 8 dated, sourced guides |
| Settings: privacy, retention, export, delete | Implemented | Notification prefs saved but not sent |
| Ops & health | Implemented | `/ops` admin-only; `/api/health` |
| Supabase repository + RLS | Implemented / untested live | RLS proven in PGlite; live Supabase not exercised (no project) |
| AI adapter | Adapter only | OpenAI-compatible; off by default; deterministic fallback tested |
| Reputation provider | Adapter only | Google Safe Browsing (needs key + terms review) |
| Billing | Deferred | Optional per brief; not started |
| Mobile app | Partial | Scan/caseworker/rescue/radar/learn; no incidents/vault/family/auth on mobile |

## Framework v2 add-on

| v2 item | Priority | Status | Notes |
|---|---|---|---|
| Universal Scan | P0 | Implemented | `/api/v1/scan`, web + mobile; explicit save consent |
| Safe Engine (separate dimensions, 5 states, abstention, contradictions) | P0 | Implemented | Policy 2.0.0; finding-level evidence/source IDs, freshness, rule version |
| Website Inspector | P0 | Partial | Static analysis live; guarded live inspector + isolated worker code + remote adapter, **not deployed**; no TLS certificate details |
| Ontology & Trust Graph (Postgres, provenance) | P0 | Implemented | Tables + RLS + temporal helper; builder + UI; persisted per check |
| Caseworker | P0 | Implemented | Existing v1 caseworker, v2 verdicts |
| Pattern intelligence: rules + fuzzy + clustering | P1 | Implemented | Lexical vectors (not semantic embeddings); candidate campaigns from own history |
| Embeddings / pgvector / NLP classifier | P1 | Deferred | Interfaces leave room; no model shipped |
| Evidence Vault / Radar / Family / Payment Rescue | P1 | As v1 above | |
| API v1 contracts | — | Implemented | Legacy routes preserved |
| Event outbox (assessment.updated etc.) | — | Partial | `assessment.updated` written in Supabase mode when a check is stored; no consumer; other two events not emitted |
| Async jobs, Redis, circuit breakers, DLQ | — | Deferred | Provider timeouts + TTL cache + outage handling implemented |
| ClamAV / YARA / Tesseract / Presidio / MISP / spaCy | — | Deferred | Pending licence/deployment review per v2 §7 |
| Labelled evaluation corpus + metrics | — | Partial | 40 synthetic cases, dev/holdout; not real-world accuracy |
| Latency measurement | — | Partial | Local engine only; API/provider latency not measured |
| SBOM | — | Deferred | `pnpm audit` in CI (non-blocking) |
