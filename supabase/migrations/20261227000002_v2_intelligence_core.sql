-- VERITY Framework v2: Safe Engine columns, Ontology & Trust Graph, assessments/findings,
-- pattern/campaign candidates and an event outbox. Additive to 20261227000001.
-- Rollback: see supabase/ROLLBACK.md (section "20261227000002").
--
-- Tenancy: VERITY is a personal product, so the tenant key is the owning user (owner_id).
-- Rows with owner_id IS NULL are SHARED intelligence; only the service role can write them,
-- and user submissions are never copied there automatically.

-- ---------------------------------------------------------------------------
-- checks: v2 verdict states and dimensions
-- ---------------------------------------------------------------------------
alter table public.checks drop constraint if exists checks_verdict_check;
update public.checks set verdict = case verdict
  when 'likely_malicious' then 'high_risk'
  when 'unclear' then 'suspicious'
  when 'no_significant_indicators' then 'no_known_threat'
  else verdict end;
alter table public.checks add constraint checks_verdict_check
  check (verdict in ('no_known_threat','suspicious','high_risk','confirmed_threat','unable_to_assess'));
alter table public.checks add column status text not null default 'completed' check (status in ('completed','provisional','unable_to_assess'));
alter table public.checks add column confidence text not null default 'low' check (confidence in ('low','medium','high'));
alter table public.checks add column severity text not null default 'low' check (severity in ('low','moderate','high','critical'));
alter table public.checks alter column score_band drop not null;
comment on column public.checks.score_band is 'DEPRECATED (v1). Superseded by status/confidence/severity; kept for rollback.';

-- ---------------------------------------------------------------------------
-- Sources (provenance registry)
-- ---------------------------------------------------------------------------
create table public.sources (
  id text primary key,
  name text not null,
  kind text not null check (kind in ('rule_engine','reputation_provider','demo_fixture','user_report','pattern_library','url_inspector','official_guidance')),
  reliability text not null check (reliability in ('high','medium','low')),
  authoritative boolean not null default false,
  licence text,
  terms_reviewed_at timestamptz,
  created_at timestamptz not null default now()
);
insert into public.sources (id, name, kind, reliability, authoritative) values
  ('src.verity.rules', 'VERITY deterministic rules', 'rule_engine', 'medium', false),
  ('src.verity.patterns', 'VERITY pattern library (illustrative templates)', 'pattern_library', 'low', false),
  ('src.verity.url-inspector', 'VERITY isolated URL inspector', 'url_inspector', 'medium', false),
  ('src.provider.google-safe-browsing', 'Google Safe Browsing', 'reputation_provider', 'high', true),
  ('src.provider.verity-demo-blocklist', 'VERITY demo blocklist (reserved test domains)', 'demo_fixture', 'low', false)
on conflict (id) do nothing;

-- ---------------------------------------------------------------------------
-- Submissions, assessments, findings
-- ---------------------------------------------------------------------------
create table public.submissions (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  input_type text not null check (input_type in ('text','url','phone','email','image')),
  redacted_preview text not null check (char_length(redacted_preview) <= 400),
  content_sha256 text check (content_sha256 is null or content_sha256 ~ '^[0-9a-f]{64}$'),
  consent_to_store boolean not null default false,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '90 days')
);
create index submissions_owner_idx on public.submissions (owner_id, created_at desc);

create table public.assessments (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  submission_id uuid references public.submissions (id) on delete cascade,
  check_id uuid references public.checks (id) on delete cascade,
  status text not null check (status in ('completed','provisional','unable_to_assess')),
  verdict text not null check (verdict in ('no_known_threat','suspicious','high_risk','confirmed_threat','unable_to_assess')),
  risk_score smallint not null check (risk_score between 0 and 100),
  risk_score_label text not null default 'heuristic_index_not_probability' check (risk_score_label = 'heuristic_index_not_probability'),
  confidence text not null check (confidence in ('low','medium','high')),
  severity text not null check (severity in ('low','moderate','high','critical')),
  source_reliability text not null check (source_reliability in ('high','medium','low')),
  freshness text not null check (freshness in ('current','ageing','stale')),
  summary text not null check (char_length(summary) <= 1000),
  engine_versions jsonb not null,
  created_at timestamptz not null default now(),
  constraint engine_versions_shape check (engine_versions ? 'policy' and engine_versions ? 'rules' and engine_versions ? 'model')
);
create index assessments_owner_idx on public.assessments (owner_id, created_at desc);

create table public.findings (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.assessments (id) on delete cascade,
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  signal_id text not null,
  category text not null check (category in ('impersonation','credential_harvesting','payment_pressure','malware','other')),
  description text not null check (char_length(description) <= 1000),
  strength text not null check (strength in ('strong','meaningful','weak','context')),
  evidence_refs text[] not null check (cardinality(evidence_refs) >= 1),
  source_ids text[] not null check (cardinality(source_ids) >= 1),
  confidence text not null check (confidence in ('low','medium','high')),
  freshness text not null check (freshness in ('current','ageing','stale')),
  assertion text not null check (assertion in ('observation','inference','allegation','verified')),
  rule_version text not null,
  observed_at timestamptz not null,
  expires_at timestamptz
);
create index findings_assessment_idx on public.findings (assessment_id);

-- ---------------------------------------------------------------------------
-- Ontology & Trust Graph
-- ---------------------------------------------------------------------------
create table public.entities (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users (id) on delete cascade, -- NULL = shared intelligence (service role only)
  entity_type text not null check (entity_type in ('account','organisation','domain','url','ip_observation','phone','email','payment_identifier','message','file','campaign','tactic','source','evidence','assessment','incident')),
  canonical_value text not null check (char_length(canonical_value) <= 512),
  value_sha256 text not null check (value_sha256 ~ '^[0-9a-f]{64}$'),
  display_label text not null check (char_length(display_label) <= 200),
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  attributes jsonb not null default '{}'::jsonb check (pg_column_size(attributes) <= 4096)
);
create unique index entities_unique_per_tenant on public.entities (coalesce(owner_id, '00000000-0000-0000-0000-000000000000'::uuid), entity_type, value_sha256);
create index entities_lookup_idx on public.entities (entity_type, value_sha256);

create table public.entity_aliases (
  id uuid primary key default gen_random_uuid(),
  entity_id uuid not null references public.entities (id) on delete cascade,
  owner_id uuid references auth.users (id) on delete cascade,
  alias text not null check (char_length(alias) <= 512),
  alias_kind text not null check (alias_kind in ('unicode_form','punycode_form','defanged','display_name','normalised')),
  created_at timestamptz not null default now()
);

create table public.entity_relationships (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users (id) on delete cascade,
  subject_id uuid not null references public.entities (id) on delete cascade,
  predicate text not null check (predicate in ('CLAIMS_TO_REPRESENT','CONTAINS','SENT_FROM','REDIRECTS_TO','RESOLVES_TO','REQUESTS_PAYMENT','IMPERSONATES','OBSERVED_WITH','ASSOCIATED_WITH','PART_OF_CAMPAIGN','SUPPORTED_BY','CONTRADICTED_BY','REPORTED_IN')),
  object_id uuid not null references public.entities (id) on delete cascade,
  source_id text not null references public.sources (id),
  evidence_refs text[] not null default '{}',
  assessment_id uuid references public.assessments (id) on delete set null,
  observed_at timestamptz not null default now(),
  valid_until timestamptz,
  confidence text not null check (confidence in ('low','medium','high')),
  verification text not null check (verification in ('unverified','observed','inferred','verified','contradicted')),
  assertion text not null check (assertion in ('claim','observation','inference','fact')),
  attributes jsonb not null default '{}'::jsonb check (pg_column_size(attributes) <= 4096),
  -- Claims can never be stored as verified facts.
  constraint claims_are_not_facts check (not (assertion = 'claim' and verification = 'verified')),
  -- Facts require verification.
  constraint facts_are_verified check (assertion <> 'fact' or verification = 'verified')
);
create index rel_subject_idx on public.entity_relationships (subject_id, predicate);
create index rel_object_idx on public.entity_relationships (object_id, predicate);
create index rel_valid_idx on public.entity_relationships (valid_until);

-- Patterns & campaign candidates (tenant-scoped; never auto-published).
create table public.patterns (
  id text primary key,
  name text not null,
  category text not null check (category in ('impersonation','credential_harvesting','payment_pressure','malware','other')),
  version text not null,
  is_illustrative boolean not null default true,
  created_at timestamptz not null default now()
);

create table public.campaigns (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users (id) on delete cascade,
  label text not null check (char_length(label) <= 140),
  status text not null default 'candidate' check (status in ('candidate','dismissed','confirmed')),
  shared_indicators text[] not null default '{}',
  member_check_ids uuid[] not null check (cardinality(member_check_ids) >= 2),
  first_seen timestamptz not null,
  last_seen timestamptz not null,
  reason text not null,
  created_at timestamptz not null default now(),
  constraint user_campaigns_cannot_self_confirm check (owner_id is null or status <> 'confirmed')
);

create table public.risk_signals (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users (id) on delete cascade,
  entity_id uuid references public.entities (id) on delete cascade,
  signal_id text not null,
  source_id text not null references public.sources (id),
  strength text not null check (strength in ('strong','meaningful','weak','context')),
  observed_at timestamptz not null default now(),
  expires_at timestamptz
);

create table public.action_plans (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  incident_id uuid references public.incidents (id) on delete cascade,
  caseworker_session_id uuid references public.caseworker_sessions (id) on delete set null,
  headline text not null,
  exposure text[] not null,
  steps jsonb not null,
  region text check (region in ('ewni','scotland')),
  created_at timestamptz not null default now()
);

-- Event outbox: assessment.updated, intelligence.indicator.observed, campaign.candidate.created.
create table public.outbox_events (
  id bigint generated always as identity primary key,
  owner_id uuid references auth.users (id) on delete cascade,
  event_type text not null check (event_type in ('assessment.updated','intelligence.indicator.observed','campaign.candidate.created')),
  payload jsonb not null check (pg_column_size(payload) <= 8192),
  created_at timestamptz not null default now(),
  processed_at timestamptz
);

-- consent_records: v2 name for the consent ledger (alias of user_consents).
create view public.consent_records with (security_invoker = true) as
  select id, user_id, purpose, version, granted_at, revoked_at from public.user_consents;

-- ---------------------------------------------------------------------------
-- RLS
-- ---------------------------------------------------------------------------
alter table public.sources enable row level security;
alter table public.submissions enable row level security;
alter table public.assessments enable row level security;
alter table public.findings enable row level security;
alter table public.entities enable row level security;
alter table public.entity_aliases enable row level security;
alter table public.entity_relationships enable row level security;
alter table public.patterns enable row level security;
alter table public.campaigns enable row level security;
alter table public.risk_signals enable row level security;
alter table public.action_plans enable row level security;
alter table public.outbox_events enable row level security;

create policy sources_read on public.sources for select to authenticated using (true);
create policy patterns_read on public.patterns for select to authenticated using (true);

create policy submissions_own on public.submissions for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy assessments_own on public.assessments for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy findings_own on public.findings for all to authenticated
  using (owner_id = auth.uid())
  with check (owner_id = auth.uid() and exists (select 1 from public.assessments a where a.id = assessment_id and a.owner_id = auth.uid()));
create policy action_plans_own on public.action_plans for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());

-- Graph: users read their own rows plus shared VERIFIED intelligence; they write only their own rows.
create policy entities_read on public.entities for select to authenticated using (owner_id = auth.uid() or owner_id is null);
create policy entities_write_own on public.entities for insert to authenticated with check (owner_id = auth.uid());
create policy entities_update_own on public.entities for update to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy entities_delete_own on public.entities for delete to authenticated using (owner_id = auth.uid());
create policy aliases_read on public.entity_aliases for select to authenticated using (owner_id = auth.uid() or owner_id is null);
create policy aliases_write_own on public.entity_aliases for insert to authenticated
  with check (owner_id = auth.uid() and exists (select 1 from public.entities e where e.id = entity_id and e.owner_id = auth.uid()));
create policy rel_read on public.entity_relationships for select to authenticated
  using (owner_id = auth.uid() or (owner_id is null and verification = 'verified'));
create policy rel_write_own on public.entity_relationships for insert to authenticated
  with check (
    owner_id = auth.uid()
    and verification <> 'verified' -- users cannot mint verified facts
    and exists (select 1 from public.entities e where e.id = subject_id and (e.owner_id = auth.uid()))
    and exists (select 1 from public.entities e where e.id = object_id and (e.owner_id = auth.uid() or e.owner_id is null))
  );
create policy rel_delete_own on public.entity_relationships for delete to authenticated using (owner_id = auth.uid());
create policy campaigns_own on public.campaigns for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy risk_signals_read on public.risk_signals for select to authenticated using (owner_id = auth.uid());
create policy outbox_insert_own on public.outbox_events for insert to authenticated with check (owner_id = auth.uid());
-- outbox select/update: service role only (consumer).

-- Temporal helper: current (non-expired) relationships for an entity visible to the caller.
create or replace function public.current_relationships(entity uuid)
returns setof public.entity_relationships
language sql stable security invoker set search_path = public as $$
  select * from public.entity_relationships r
  where (r.subject_id = entity or r.object_id = entity)
    and (r.valid_until is null or r.valid_until > now())
    and r.verification <> 'contradicted';
$$;

-- Family summaries use the v2 high-risk verdicts.
create or replace function public.family_member_summaries(gid uuid)
returns table (membership_id uuid, user_id uuid, display_name text, role text, scopes text[], high_risk_checks_30d integer, last_high_risk_at timestamptz, open_incidents integer)
language sql stable security definer set search_path = public as $$
  select m.id, m.user_id, coalesce(p.display_name, ''), m.role, m.scopes,
    case when 'high_risk_alerts' = any(m.scopes) then (select count(*)::int from public.checks c where c.owner_id = m.user_id and c.verdict in ('high_risk','confirmed_threat') and c.created_at > now() - interval '30 days') end,
    case when 'high_risk_alerts' = any(m.scopes) then (select max(c.created_at) from public.checks c where c.owner_id = m.user_id and c.verdict in ('high_risk','confirmed_threat')) end,
    case when 'incident_status' = any(m.scopes) then (select count(*)::int from public.incidents i where i.owner_id = m.user_id and i.status <> 'resolved') end
  from public.family_memberships m
  join public.family_groups g on g.id = m.group_id
  left join public.profiles p on p.id = m.user_id
  where m.group_id = gid and g.owner_id = auth.uid() and m.user_id <> auth.uid()
    and m.consented_at is not null and m.revoked_at is null;
$$;

-- Invitation preview for the invitee (who cannot read the invitations table directly).
create or replace function public.preview_family_invitation(invite_token text)
returns table (group_name text, invitee_label text, role text, scopes text[], expires_at timestamptz)
language sql stable security definer set search_path = public as $$
  select g.name, i.invitee_label, i.role, i.scopes, i.expires_at
  from public.family_invitations i join public.family_groups g on g.id = i.group_id
  where i.token_hash = encode(sha256(convert_to(invite_token, 'UTF8')), 'hex')
    and i.revoked_at is null and i.accepted_at is null and i.expires_at > now()
    and auth.uid() is not null;
$$;

-- Fix: array_length('{}') is NULL, so use cardinality() to require at least one scope.
alter table public.family_invitations drop constraint if exists family_invitations_scopes_check;
alter table public.family_invitations add constraint family_invitations_scopes_check
  check (cardinality(scopes) >= 1 and scopes <@ array['high_risk_alerts','incident_status']::text[]);
