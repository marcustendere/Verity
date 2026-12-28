# Migration rollback notes

Migrations are forward-only in production. To roll back, apply the reverse SQL
below in a transaction **after taking a backup** (`supabase db dump`). Never
roll back in production without a reviewed change request.

## 20261227000002 (v2 intelligence core)

```sql
begin;
drop function if exists public.preview_family_invitation(text);
drop function if exists public.current_relationships(uuid);
drop view if exists public.consent_records;
drop table if exists public.outbox_events, public.action_plans, public.risk_signals, public.campaigns,
  public.patterns, public.entity_relationships, public.entity_aliases, public.entities,
  public.findings, public.assessments, public.submissions, public.sources cascade;
alter table public.checks drop column if exists status, drop column if exists confidence, drop column if exists severity;
alter table public.checks drop constraint if exists checks_verdict_check;
update public.checks set verdict = case verdict when 'high_risk' then 'likely_malicious' when 'confirmed_threat' then 'likely_malicious'
  when 'no_known_threat' then 'no_significant_indicators' when 'unable_to_assess' then 'unclear' else verdict end,
  score_band = coalesce(score_band, 'low');
alter table public.checks alter column score_band set not null;
alter table public.checks add constraint checks_verdict_check check (verdict in ('likely_malicious','suspicious','unclear','no_significant_indicators'));
-- Re-create the v1 family_member_summaries() from 20261227000001 afterwards.
commit;
```

Data loss: Trust Graph, assessments/findings and campaign candidates are dropped.

## 20261227000001 (core)

Rolling back the core migration removes all VERITY data. Only do this on a
disposable database: `supabase db reset`.

## 20261228000001 (intelligence feeds)

```sql
drop function if exists public.intel_link_lookalikes(jsonb);
drop function if exists public.intel_corroborate();
drop function if exists public.intel_expire(timestamptz);
drop view if exists public.intel_source_health;
drop table if exists public.intel_job_runs, public.intel_clusters, public.intel_scenarios, public.intel_advisories, public.intel_source_runs, public.intel_feed_state;
drop index if exists public.observations_upsert_key, public.observations_domain_hash_idx, public.observations_expiry_idx;
alter table public.intelligence_observations drop constraint if exists early_warning_is_inference;
alter table public.intelligence_observations drop column if exists display_value, drop column if exists domain_hash, drop column if exists retrieved_at, drop column if exists brand_id, drop column if exists assertion, drop column if exists category;
delete from public.sources where kind in ('indicator_feed','advisory_feed','ct_log','registry_lookup');
alter table public.sources drop column if exists redistribution, drop column if exists use_policy;
alter table public.sources drop constraint if exists sources_kind_check;
alter table public.sources add constraint sources_kind_check check (kind in ('rule_engine','reputation_provider','demo_fixture','user_report','pattern_library','url_inspector','official_guidance'));
```
