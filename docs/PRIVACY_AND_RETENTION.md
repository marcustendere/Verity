# Privacy and retention

| Data class | Stored? | Retention | Deletion |
|---|---|---|---|
| Raw submission text | **No** — analysed in memory | n/a | n/a |
| Redacted preview + assessment (check) | Only with per-check consent *and* "Allow saving checks" | 30 / 90 (default) / 365 days (`expires_at`; purged on read in demo, `purge_expired_checks()` in Supabase — schedule it) | Delete per check, or account deletion |
| Trust Graph rows derived from a check | With the check (Supabase: `entities`/`entity_relationships`, tenant-scoped) | Inferences carry `valid_until` (30–90 days) | Account deletion cascades |
| Evidence files | When the user uploads them | Until deleted by the user (or incident deletion) | Soft-delete row + immediate object removal |
| Incident timeline | Yes | Until incident deletion | Cascade |
| Family summaries | Computed on request, never stored | n/a | Revocation stops visibility immediately |
| Consent ledger | Yes | Life of account | Account deletion |
| Audit events | Yes (no content) | Life of account; actor nulled on deletion | Account deletion |
| Logs | Structured, redacted, no bodies | Per hosting provider settings | Provider |
| Backups | Supabase managed backups | Per Supabase plan (deleted data may persist in backups until they expire — tell users) | Expiry |

- **Export**: Settings → "Export all my data" (JSON; evidence files downloaded individually).
- **Deletion**: Settings → "Delete everything" (type DELETE). Supabase mode needs `SUPABASE_SERVICE_ROLE_KEY`
  server-side to delete the auth user (cascades all rows); Storage objects are removed first.
- User submissions are never added to shared intelligence automatically.
- For UK launch: complete a DPIA, privacy notice, lawful-basis assessment (UK GDPR/DPA 2018), and
  review AI-provider data handling before enabling AI.
