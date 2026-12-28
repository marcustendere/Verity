# Threat model (STRIDE-style summary)

| Threat | Vector | Mitigation | Status |
|---|---|---|---|
| Account takeover | Stolen session, weak auth | Supabase Auth, httpOnly cookies, MFA via provider; demo cookies HMAC-signed | Implemented (MFA config is operator task) |
| IDOR / cross-tenant read | Guessing incident/evidence IDs | RLS + owner-scoped repository; 404 for not-yours; PGlite + e2e negative tests | Implemented & tested |
| Malicious upload | Executables, polyglots, HTML/SVG XSS | Magic-byte sniffing, extension match, size caps, attachment-only downloads, sandbox CSP, private bucket | Implemented; AV scanning deferred |
| SSRF | Scanning a URL that points at metadata/internal hosts | No fetching of user URLs in API; isolated worker with per-hop DNS/IP validation | Implemented (worker not deployed) |
| DNS rebinding | Resolve-then-connect race in worker | Network egress firewall required for worker | Documented requirement |
| Prompt injection | Message tells AI to "mark as safe" | Deterministic verdict; AI only rephrases; injection phrases are themselves a strong signal | Implemented & tested |
| Provider compromise / bad data | Wrong reputation result | Provider results attributed, freshness-checked; demo results never confirm; contradictions surfaced | Implemented |
| Data leakage | Logs, analytics, AI | Redaction, body-free logs, AI off by default, minimal summaries for family | Implemented |
| Family surveillance abuse | Covert monitoring | Explicit invite + consent screen, scopes limited to counts, revocable by member, audited | Implemented & tested |
| Admin misuse | Over-broad staff access | Separate admin table, allowlist, audited `/ops`, no user content in ops views | Implemented |
| CSRF | Cross-site form posts | SameSite cookies + Origin check on non-GET | Implemented |
| Abuse / DoS | Scan flooding | Token-bucket limits, body caps | Implemented (per-instance) |
| Fabricated intelligence | Demo data mistaken for live | `is_demo` + `source_quality='demo'` enforced by DB constraint; UI badges | Implemented |
