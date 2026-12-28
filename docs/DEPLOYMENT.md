# Deployment

> Nothing has been deployed. These are the exact steps for the operator. Do not enable paid
> services or real users before the release gates in `docs/SECURITY.md` are met.

## 1. Supabase

1. Create a project (UK/EU region). In **Auth → URL configuration** set Site URL to your web origin and
   add `https://<your-domain>/auth/callback` as a redirect URL. Enable MFA (TOTP) in Auth settings.
2. Install the CLI and apply migrations:
   ```bash
   pnpm dlx supabase@latest login
   pnpm dlx supabase@latest link --project-ref <project-ref>
   pnpm dlx supabase@latest db push          # applies supabase/migrations/* in order
   psql "$SUPABASE_DB_URL" -f supabase/seed/seed.sql   # optional: official advisories + pattern metadata (demo rows are labelled)
   ```
   Local alternative: `pnpm dlx supabase@latest start && pnpm dlx supabase@latest db reset`.
3. The migration creates the private `evidence` bucket and its policies. Confirm in **Storage** that it is **not public**.
4. Schedule retention: create a daily cron (pg_cron or Supabase Scheduled Function) running
   `select public.purge_expired_checks();`.
5. Verify RLS with two real test accounts (sign in as A, create an incident; sign in as B, confirm
   `/api/incidents/<A's id>` returns 404). The same checks run automatically in `pnpm test` via PGlite.
6. Add operators to `public.admin_users` and to `VERITY_ADMIN_USER_IDS`.

## 2. Vercel (web)

1. Import `marcustendere/Verity` in Vercel. **Root Directory:** `apps/web`. Framework: Next.js.
   Install command: `cd ../.. && pnpm install --frozen-lockfile`. Build command: `cd ../.. && pnpm --filter @verity/web build`.
   Node.js 22.
2. Environment variables (Production + Preview): `NEXT_PUBLIC_APP_URL`, `NEXT_PUBLIC_SUPABASE_URL`,
   `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` (server only), `VERITY_SESSION_SECRET`
   (32+ random chars), `VERITY_ADMIN_USER_IDS`. Optional: `URL_INTELLIGENCE_API_KEY`, `AI_PROVIDER`,
   `AI_API_KEY`, `AI_MODEL`, `URL_INSPECTOR_ENDPOINT`, `URL_INSPECTOR_SECRET`.
3. Deploy a Preview, then smoke-test on the HTTPS URL: `/api/health` returns `mode: "supabase"`;
   run a scan; create an incident; upload a PNG; download it (signed URL); export; delete account.
4. Run the e2e suite against the preview: `E2E_EXTERNAL_SERVER=1 E2E_PORT=443 …` (or point
   `baseURL` at the preview) — note the e2e suite assumes demo mode for onboarding without sign-in.
5. Add the custom domain, then publish the privacy notice, terms and support contact.

> Without Supabase variables the deployment runs in **demo mode** (banner shown, data per-instance and
> temporary). Do not use demo mode for real users.

## 3. Isolated URL inspector (optional)

Deploy `services/url-inspector` to a separate container/account with egress rules blocking private
ranges (see its README). Set `URL_INSPECTOR_ENDPOINT` and `URL_INSPECTOR_SECRET` in Vercel.

## 4. EAS (mobile)

```bash
cd apps/mobile
pnpm dlx eas-cli@latest login
pnpm dlx eas-cli@latest init                 # writes extra.eas.projectId into app.json
pnpm dlx eas-cli@latest env:create --name EXPO_PUBLIC_WEB_URL --value https://<your-domain> --environment production
pnpm dlx eas-cli@latest build --platform android --profile preview
pnpm dlx eas-cli@latest build --platform ios --profile preview      # needs an Apple Developer account
```
Before store submission: app icons/splash, privacy nutrition labels / Data safety form, store
listing, and review that no paid features bypass Apple/Google in-app purchase rules (billing is not
implemented in this version).

## Release gates

Block release if any of: auth/RLS tests fail, secret scan fails, evidence bucket is public,
`VERITY_SESSION_SECRET` unset, demo mode in production, critical/high dependency findings without a
disposition, or official resource links not re-verified within 90 days.
