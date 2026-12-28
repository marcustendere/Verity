# VERITY

**Personal fraud protection, investigation and recovery — UK-first.**
Check a suspicious message, link, phone number, email or QR code; see the evidence behind the
verdict; get a prioritised recovery plan with verified UK contacts; keep a private incident record;
and look out for family members with their consent.

> Status: working local build with tests. **Not deployed. Not production-ready** until the release
> gates in [docs/SECURITY.md](docs/SECURITY.md) and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) are met.
> Without Supabase keys the web app runs in a clearly labelled **demo mode**.

## Quick start

```bash
corepack enable            # or install pnpm 12
pnpm install
pnpm dev                   # http://localhost:3000 (demo mode, no keys needed)
```

| Command | What it does |
|---|---|
| `pnpm lint` | ESLint (zero warnings) |
| `pnpm typecheck` | `tsc` for every package, the web app and the mobile app |
| `pnpm test` | Vitest: unit + integration (real migrations + RLS in PGlite) + evaluation |
| `pnpm build` | Next.js production build |
| `pnpm test:e2e` | Playwright journeys (starts `next start` on :3100; run `pnpm build` first) |
| `pnpm mobile:check` | Expo typecheck + `expo config` validation |
| `pnpm secrets:scan` | Fails on committed credentials |
| `cd apps/mobile && pnpm start` | Expo dev server (Expo Go / simulators) |

## What's inside

- `apps/web` — Next.js 16 App Router: Universal Scan, results with evidence & provenance, Website
  Inspector, Caseworker, Payment Rescue, incidents + timeline + export, Evidence Vault, Scam Radar,
  Family protection, learning centre, settings (export/delete), restricted ops, versioned `/api/v1`.
- `apps/mobile` — Expo SDK 58: on-device Scan (offline), Caseworker, Payment Rescue, Radar, Learn.
- `packages/core` — Safe Engine (v2 verdict policy), URL/domain intelligence, rules, patterns,
  Trust Graph, caseworker, verified UK resources.
- `packages/intelligence` · `packages/security` · `packages/ui` — adapters, defences, tokens.
- `supabase/` — migrations with RLS on every table, seed, rollback notes.
- `services/url-inspector` — reference isolated worker for live URL inspection (off by default).

Read next: [Architecture](docs/ARCHITECTURE.md) · [API contracts](docs/API_CONTRACTS.md) ·
[Security](docs/SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) ·
[Privacy & retention](docs/PRIVACY_AND_RETENTION.md) · [Deployment](docs/DEPLOYMENT.md) ·
[Evaluation](docs/EVALUATION.md) · [Feature matrix](docs/FEATURE_MATRIX.md) ·
[How VERITY compares](docs/COMPARISON.md)

## Principles

Evidence before confidence · no invented certainty (no fraud "percentages") · action over alarm ·
privacy by design · human control (VERITY never pays, contacts banks or changes accounts) ·
accessible by default.

## Versions (pinned)

Node 22 · pnpm 12.30 · TypeScript 5.9.3 · Next.js 16.5.3 · React 19.3.0 · Expo 58.1.5 /
React Native 0.88.2 · Zod 4.6.7 · tldts 7.6.10 · Vitest 5.1.2 · Playwright 1.66.1 ·
@supabase/supabase-js 2.121.0 · @supabase/ssr 0.12.7 · PGlite 0.6.4 (tests only).
