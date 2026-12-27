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
