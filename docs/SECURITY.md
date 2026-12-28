# Security

## Controls implemented

- **AuthN**: Supabase Auth (when configured) via `@supabase/ssr` cookies; demo mode uses an
  HMAC-SHA-256-signed, httpOnly, SameSite=Lax cookie (forged/tampered cookies are rejected — tested).
- **AuthZ**: every route goes through `route()`; data access through the `Repository`, which is
  owner-scoped (memory) or RLS-enforced (Supabase). Not-yours and not-found both return 404 (no IDOR oracle).
- **RLS** on every public table (`tests/integration/rls.test.ts`, `trust-graph-rls.test.ts` run the real
  migrations in PGlite and prove cross-user denial, append-only timeline/audit, no self-escalation of
  family scopes, claims-not-facts and private storage objects).
- **Admin separation**: `admin_users` table with no client policies; `/ops` requires `VERITY_ADMIN_USER_IDS`.
- **SSRF**: VERITY never fetches user URLs in the API process. `safeFetch`/`assertSafeOutboundUrl`
  enforce https (http only for the isolated inspector), port allowlist, host allowlist, DNS resolution
  with private/loopback/link-local/CGNAT/metadata/ULA blocking, manual redirects re-validated per hop,
  timeouts and size caps. Live inspection is designed for a separate isolated worker.
- **Uploads**: size (10 MB, 100 MB/user), extension ↔ magic-byte match, executables/archives/HTML/SVG
  rejected, randomised user-scoped storage keys, private bucket, 60-s signed URLs, downloads served with
  `content-disposition: attachment`, `nosniff` and a sandbox CSP. Files are never executed or rendered by VERITY.
- **Rate limits** on scan, caseworker, uploads, incident creation, family invites/accepts and URL inspection.
- **Request-size limits** on every route; Zod validation; safe errors with correlation IDs.
- **Redaction**: card numbers, sort codes, NI numbers, IBANs, emails, phones, OTPs, passwords, tokens and
  JWTs are removed from stored previews and logs; log helper omits message bodies entirely.
- **Headers**: CSP (no third-party origins), X-Frame-Options DENY, nosniff, Referrer-Policy,
  Permissions-Policy, COOP; `poweredByHeader` off. Same-origin check on state-changing requests.
- **AI**: off by default; receives only structured findings (redacted), system prompt treats content as
  untrusted data, output schema-validated and filtered, cannot change the verdict, fetch, or act.
- **Secrets**: server-only env vars; `.env.example` only; `pnpm secrets:scan` in CI.

## Known gaps / before production

- In-memory rate limiter is per instance — use a shared store (Redis/Upstash/Postgres) in production.
- Demo mode must not be used for real users (per-instance data, no account recovery).
- CSP allows `'unsafe-inline'` scripts/styles (Next.js inline runtime); move to nonces.
- No malware scanning of uploads (ClamAV/YARA adapters deferred pending licence/deployment review).
- DNS-rebinding window in the live inspector must be closed by network egress rules in the worker.
- Official resource links must be re-verified at least quarterly (`RESOURCES_VERIFIED_ON`).
- Dependency audit runs in CI as non-blocking; review findings before release.

Report vulnerabilities privately to the maintainers (add a `security@` contact before launch).
