-- VERITY intelligence feeds, early warning and scheduled-job audit. Additive.
-- Rollback: see supabase/ROLLBACK.md (section "20261228000001").
--
-- All tables here are SHARED intelligence written only by the service role
-- (scheduled jobs). Indicator values are stored as sha256 hashes; only
-- early-warning lookalike domains (public CT data) keep a defanged display value.

-- Sources registry: new kinds for live feeds.
alter table public.sources drop constraint if exists sources_kind_check;
alter table public.sources add constraint sources_kind_check
  check (kind in ('rule_engine','reputation_provider','demo_fixture','user_report','pattern_library','url_inspector','official_guidance','indicator_feed','advisory_feed','ct_log','registry_lookup'));
alter table public.sources add column if not exists use_policy text check (use_policy in ('enabled','needs_key','needs_agreement'));
alter table public.sources add column if not exists redistribution text check (redistribution in ('allowed','allowed_with_attribution','forbidden','unclear'));
insert into public.sources (id, name, kind, reliability, authoritative, licence, terms_reviewed_at, use_policy, redistribution) values
  ('src.feed.phishstats', 'PhishStats', 'indicator_feed', 'medium', false, 'PhishStats Terms of Service (Jun 2026)', '2026-12-28', 'enabled', 'forbidden'),
  ('src.feed.phishtank', 'PhishTank (Cisco Talos)', 'indicator_feed', 'high', true, 'Cisco PhishTank terms; app key required', '2026-12-28', 'needs_key', 'unclear'),
  ('src.feed.urlhaus', 'abuse.ch URLhaus', 'indicator_feed', 'high', true, 'abuse.ch Terms of Use (21 Oct 2026)', '2026-12-28', 'needs_key', 'unclear'),
  ('src.feed.threatfox', 'abuse.ch ThreatFox', 'indicator_feed', 'high', true, 'abuse.ch Terms of Use (21 Oct 2026)', '2026-12-28', 'needs_key', 'unclear'),
  ('src.feed.fca-warnings', 'FCA Warning List (warnings RSS)', 'indicator_feed', 'high', true, 'FCA website terms: written permission required', '2026-12-28', 'needs_agreement', 'forbidden'),
  ('src.feed.govuk-news', 'GOV.UK news and communications', 'advisory_feed', 'high', true, 'Open Government Licence v3.0', '2026-12-28', 'enabled', 'allowed_with_attribution'),
  ('src.feed.ncsc', 'NCSC news', 'advisory_feed', 'high', true, 'Open Government Licence v3.0', '2026-12-28', 'enabled', 'allowed_with_attribution'),
  ('src.ct.letsencrypt-sycamore', 'Certificate Transparency logs (Let''s Encrypt)', 'ct_log', 'low', false, 'Public CT logs (static-ct-api)', '2026-12-28', 'enabled', 'allowed'),
  ('src.registry.companies-house', 'Companies House API', 'registry_lookup', 'high', true, 'Companies House public data; free key', '2026-12-28', 'needs_key', 'allowed_with_attribution')
on conflict (id) do update set licence = excluded.licence, terms_reviewed_at = excluded.terms_reviewed_at, use_policy = excluded.use_policy, redistribution = excluded.redistribution, kind = excluded.kind;

-- Observations: provenance, epistemic status and upsert key.
alter table public.intelligence_observations add column if not exists category text not null default 'phishing'
  check (category in ('phishing','malware','unauthorised_firm','lookalike_precampaign'));
alter table public.intelligence_observations add column if not exists assertion text not null default 'allegation'
  check (assertion in ('observation','inference','allegation','verified'));
alter table public.intelligence_observations add column if not exists brand_id text check (brand_id is null or char_length(brand_id) <= 40);
alter table public.intelligence_observations add column if not exists retrieved_at timestamptz not null default now();
alter table public.intelligence_observations add column if not exists domain_hash text check (domain_hash is null or domain_hash ~ '^[0-9a-f]{64}$');
alter table public.intelligence_observations add column if not exists display_value text check (display_value is null or (char_length(display_value) <= 260 and category = 'lookalike_precampaign'));
-- Early-warning items can never be presented as verified.
alter table public.intelligence_observations add constraint early_warning_is_inference
  check (category <> 'lookalike_precampaign' or assertion = 'inference');
create unique index if not exists observations_upsert_key on public.intelligence_observations (source_id, indicator_type, indicator_hash);
create index if not exists observations_domain_hash_idx on public.intelligence_observations (domain_hash) where domain_hash is not null;
create index if not exists observations_expiry_idx on public.intelligence_observations (expires_at);

create table public.intel_feed_state (
  source_id text primary key references public.sources (id),
  etag text,
  last_modified text,
  last_fetched_at timestamptz
);

create table public.intel_source_runs (
  id bigint generated always as identity primary key,
  source_id text not null references public.sources (id),
  started_at timestamptz not null,
  status text not null check (status in ('ok','not_modified','skipped','error')),
  reason text check (reason is null or char_length(reason) <= 300),
  raw_count integer not null default 0,
  upserted integer not null default 0,
  duration_ms integer not null default 0,
  http_status smallint
);
create index intel_source_runs_idx on public.intel_source_runs (source_id, started_at desc);

create table public.intel_advisories (
  id text primary key,
  source_id text not null references public.sources (id),
  title text not null check (char_length(title) <= 200),
  link text not null check (link ~ '^https://'),
  published_at timestamptz,
  retrieved_at timestamptz not null,
  expires_at timestamptz not null,
  summary text not null check (char_length(summary) <= 400),
  tags jsonb not null default '{}'::jsonb
);
create index intel_advisories_pub_idx on public.intel_advisories (published_at desc);

create table public.intel_scenarios (
  id text primary key,
  rank smallint not null,
  rank_source text not null check (rank_source in ('jev','deterministic')),
  generated_at timestamptz not null default now(),
  payload jsonb not null check (payload->>'label' = 'scenario_not_prediction')
);

create table public.intel_clusters (
  id text primary key,
  status text not null default 'candidate' check (status in ('candidate','dismissed','confirmed')),
  members integer not null check (members >= 2),
  payload jsonb not null,
  updated_at timestamptz not null default now()
);

create table public.intel_job_runs (
  id bigint generated always as identity primary key,
  job text not null check (job in ('ingest','ct_watch','enrich','cluster','scenario_rank','expire')),
  started_at timestamptz not null,
  finished_at timestamptz not null,
  outcome text not null check (outcome in ('success','error','skipped')),
  detail jsonb not null default '{}'::jsonb check (pg_column_size(detail) <= 16384)
);
create index intel_job_runs_idx on public.intel_job_runs (job, started_at desc);

-- Health view: last run and last success per source.
create view public.intel_source_health with (security_invoker = true) as
  select s.id as source_id, s.name, s.kind, s.use_policy,
    (select r.started_at from public.intel_source_runs r where r.source_id = s.id order by r.started_at desc limit 1) as last_run_at,
    (select r.status from public.intel_source_runs r where r.source_id = s.id order by r.started_at desc limit 1) as last_status,
    (select r.started_at from public.intel_source_runs r where r.source_id = s.id and r.status in ('ok','not_modified') order by r.started_at desc limit 1) as last_success_at
  from public.sources s where s.kind in ('indicator_feed','advisory_feed','ct_log','registry_lookup');

-- RLS: users may read advisories, scenarios and health; observations, runs, clusters and job logs are service-role only.
alter table public.intel_feed_state enable row level security;
alter table public.intel_source_runs enable row level security;
alter table public.intel_advisories enable row level security;
alter table public.intel_scenarios enable row level security;
alter table public.intel_clusters enable row level security;
alter table public.intel_job_runs enable row level security;
create policy intel_advisories_read on public.intel_advisories for select to authenticated using (expires_at > now());
create policy intel_scenarios_read on public.intel_scenarios for select to authenticated using (true);
create policy intel_source_runs_read on public.intel_source_runs for select to authenticated using (true);

-- TTL expiry (called by the 'expire' job).
create or replace function public.intel_expire(at timestamptz default now())
returns jsonb language plpgsql security definer set search_path = public as $$
declare o integer; a integer;
begin
  delete from public.intelligence_observations where expires_at <= at; get diagnostics o = row_count;
  delete from public.intel_advisories where expires_at <= at; get diagnostics a = row_count;
  delete from public.entity_relationships where owner_id is null and source_id = 'src.ct.letsencrypt-sycamore' and valid_until <= at;
  return jsonb_build_object('observations', o, 'advisories', a);
end $$;

-- Corroboration: a CT lookalike also listed by a phishing/regulator feed becomes medium confidence (still an inference).
create or replace function public.intel_corroborate()
returns integer language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  update public.intelligence_observations ew set confidence_label = 'medium', metadata = ew.metadata || '{"corroborated": true}'::jsonb
  where ew.category = 'lookalike_precampaign' and coalesce((ew.metadata->>'corroborated')::boolean, false) = false
    and exists (select 1 from public.intelligence_observations f where f.category <> 'lookalike_precampaign' and f.expires_at > now()
                and (f.domain_hash = ew.indicator_hash or (f.indicator_type = 'domain' and f.indicator_hash = ew.indicator_hash)));
  get diagnostics n = row_count;
  return n;
end $$;

-- Trust Graph link for early-warning lookalikes: domain IMPERSONATES brand, as a low-confidence INFERENCE that expires.
create or replace function public.intel_link_lookalikes(items jsonb)
returns integer language plpgsql security definer set search_path = public as $$
declare it jsonb; d uuid; b uuid; n integer := 0;
begin
  for it in select * from jsonb_array_elements(items) loop
    insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label, attributes)
      values (null, 'domain', left(it->>'domain', 512), it->>'domain_sha256', left(replace(it->>'domain', '.', '[.]'), 200), jsonb_build_object('early_warning', true))
      on conflict (coalesce(owner_id, '00000000-0000-0000-0000-000000000000'::uuid), entity_type, value_sha256) do update set last_seen = now()
      returning id into d;
    insert into public.entities (owner_id, entity_type, canonical_value, value_sha256, display_label)
      values (null, 'organisation', it->>'brand_id', encode(sha256(convert_to('organisation:' || (it->>'brand_id'), 'utf8')), 'hex'), it->>'brand_id')
      on conflict (coalesce(owner_id, '00000000-0000-0000-0000-000000000000'::uuid), entity_type, value_sha256) do update set last_seen = now()
      returning id into b;
    if not exists (select 1 from public.entity_relationships r where r.owner_id is null and r.subject_id = d and r.object_id = b and r.predicate = 'IMPERSONATES' and r.source_id = it->>'source_id') then
      insert into public.entity_relationships (owner_id, subject_id, predicate, object_id, source_id, observed_at, valid_until, confidence, verification, assertion, attributes)
        values (null, d, 'IMPERSONATES', b, it->>'source_id', (it->>'observed_at')::timestamptz, (it->>'valid_until')::timestamptz, 'low', 'inferred', 'inference', jsonb_build_object('label', 'early warning signal'));
      n := n + 1;
    end if;
  end loop;
  return n;
end $$;

revoke all on function public.intel_expire(timestamptz) from public, anon, authenticated;
revoke all on function public.intel_corroborate() from public, anon, authenticated;
revoke all on function public.intel_link_lookalikes(jsonb) from public, anon, authenticated;
grant execute on function public.intel_expire(timestamptz) to service_role;
grant execute on function public.intel_corroborate() to service_role;
grant execute on function public.intel_link_lookalikes(jsonb) to service_role;
