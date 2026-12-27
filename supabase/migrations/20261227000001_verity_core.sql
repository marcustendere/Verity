-- VERITY core schema, Row Level Security and storage policies.
-- Target: Supabase Postgres (15+). Relies on Supabase-provided schemas:
--   auth.users, auth.uid(), storage.buckets, storage.objects, storage.foldername().
-- Every user-owned table has RLS enabled. Family sharing is exposed only through
-- SECURITY DEFINER functions that return minimal, consented summaries.

set check_function_bodies = off;

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------
create or replace function public.touch_updated_at() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

-- ---------------------------------------------------------------------------
-- Profiles, settings, admin separation
-- ---------------------------------------------------------------------------
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 60),
  locale text not null default 'en-GB' check (char_length(locale) <= 10),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create trigger profiles_touch before update on public.profiles for each row execute function public.touch_updated_at();

create table public.user_settings (
  user_id uuid primary key references auth.users (id) on delete cascade,
  store_checks boolean not null default true,
  retention_days integer not null default 90 check (retention_days in (30, 90, 365)),
  notify_high_risk boolean not null default true,
  notify_radar boolean not null default false,
  onboarded boolean not null default false,
  updated_at timestamptz not null default now()
);
create trigger user_settings_touch before update on public.user_settings for each row execute function public.touch_updated_at();

-- Operations staff. Deliberately separate from user data; no client policies.
create table public.admin_users (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role text not null check (role in ('support', 'source_reviewer', 'superadmin')),
  granted_at timestamptz not null default now()
);

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admin_users where user_id = auth.uid());
$$;

-- ---------------------------------------------------------------------------
-- Incidents, checks, evidence, timeline
-- ---------------------------------------------------------------------------
create table public.incidents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  title text not null check (char_length(title) between 3 and 140),
  incident_type text not null check (incident_type in ('phishing_message','bank_transfer_fraud','card_fraud','crypto_fraud','account_takeover','identity_theft','remote_access','purchase_scam','other')),
  status text not null default 'open' check (status in ('open','monitoring','resolved')),
  severity text not null default 'medium' check (severity in ('low','medium','high','critical')),
  summary text not null default '' check (char_length(summary) <= 2000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index incidents_owner_updated_idx on public.incidents (owner_id, updated_at desc);
create trigger incidents_touch before update on public.incidents for each row execute function public.touch_updated_at();

create table public.checks (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  incident_id uuid references public.incidents (id) on delete set null,
  input_type text not null check (input_type in ('text','url','phone','email','image')),
  redacted_input text not null check (char_length(redacted_input) <= 400),
  verdict text not null check (verdict in ('likely_malicious','suspicious','unclear','no_significant_indicators')),
  score_band text not null check (score_band in ('high','elevated','low','minimal')),
  explanation jsonb not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '90 days')
);
create index checks_owner_created_idx on public.checks (owner_id, created_at desc);
create index checks_expires_idx on public.checks (expires_at);

create table public.evidence_items (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  incident_id uuid not null references public.incidents (id) on delete cascade,
  file_name text not null check (char_length(file_name) between 1 and 180),
  storage_path text not null unique,
  media_type text not null check (media_type in ('image/png','image/jpeg','image/webp','image/gif','application/pdf','text/plain')),
  file_size bigint not null check (file_size > 0 and file_size <= 10485760),
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  constraint evidence_path_scoped check (storage_path like owner_id::text || '/%')
);
create index evidence_incident_idx on public.evidence_items (incident_id);

create table public.incident_events (
  id uuid primary key default gen_random_uuid(),
  incident_id uuid not null references public.incidents (id) on delete cascade,
  actor_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  event_type text not null check (event_type in ('created','note','status_changed','evidence_added','evidence_deleted','check_linked','action_recorded','caseworker_plan','exported','updated')),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index incident_events_incident_idx on public.incident_events (incident_id, created_at);

create table public.caseworker_sessions (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  incident_id uuid references public.incidents (id) on delete set null,
  initial_check_id uuid references public.checks (id) on delete set null,
  scenario text not null check (scenario in ('suspicious_message','think_scammed','sent_money','account_hacked')),
  answers jsonb not null default '{}'::jsonb,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index caseworker_owner_idx on public.caseworker_sessions (owner_id, updated_at desc);
create trigger caseworker_touch before update on public.caseworker_sessions for each row execute function public.touch_updated_at();

-- ---------------------------------------------------------------------------
-- Intelligence
-- ---------------------------------------------------------------------------
create table public.threat_advisories (
  id text primary key,
  title text not null,
  body text not null,
  region text not null default 'GB',
  channel text not null check (channel in ('sms','email','phone','social','web','messaging','post','any')),
  affected_brand text,
  indicators text[] not null default '{}',
  source_name text not null,
  source_url text check (source_url is null or source_url ~ '^https://'),
  source_quality text not null check (source_quality in ('official','reputable','unverified','demo')),
  published_at timestamptz,
  retrieved_at timestamptz not null,
  expires_at timestamptz,
  status text not null default 'active' check (status in ('active','expired','under_review')),
  is_demo boolean not null default false,
  constraint demo_is_labelled check (is_demo = (source_quality = 'demo'))
);
create index advisories_region_channel_idx on public.threat_advisories (region, channel, status);

create table public.intelligence_observations (
  id uuid primary key default gen_random_uuid(),
  indicator_type text not null check (indicator_type in ('url','domain','phone','email')),
  indicator_hash text not null check (indicator_hash ~ '^[0-9a-f]{64}$'),
  source_id text not null,
  verdict text not null check (verdict in ('malicious','suspicious','clean','unknown','unavailable')),
  confidence_label text not null check (confidence_label in ('high','medium','low')),
  observed_at timestamptz not null default now(),
  expires_at timestamptz not null,
  metadata jsonb not null default '{}'::jsonb
);
create index observations_lookup_idx on public.intelligence_observations (indicator_type, indicator_hash, expires_at);

-- ---------------------------------------------------------------------------
-- Family protection (explicit, consented, revocable, audited)
-- ---------------------------------------------------------------------------
create table public.family_groups (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  name text not null check (char_length(name) between 2 and 60),
  created_at timestamptz not null default now()
);

create table public.family_memberships (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.family_groups (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null check (role in ('owner','guardian','member')),
  scopes text[] not null default '{}' check (scopes <@ array['high_risk_alerts','incident_status']::text[]),
  consented_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  unique (group_id, user_id)
);

create table public.family_invitations (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.family_groups (id) on delete cascade,
  invited_by uuid not null default auth.uid() references auth.users (id) on delete cascade,
  invitee_label text not null check (char_length(invitee_label) between 1 and 60),
  role text not null check (role in ('guardian','member')),
  scopes text[] not null check (array_length(scopes, 1) >= 1 and scopes <@ array['high_risk_alerts','incident_status']::text[]),
  token_hash text not null unique check (token_hash ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz not null default (now() + interval '7 days'),
  accepted_by uuid references auth.users (id) on delete set null,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.user_consents (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  purpose text not null check (purpose in ('terms','store_checks','family_sharing','ai_explanations')),
  version text not null,
  granted_at timestamptz not null default now(),
  revoked_at timestamptz
);
create index user_consents_user_idx on public.user_consents (user_id, purpose);

create table public.audit_events (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid default auth.uid() references auth.users (id) on delete set null,
  action text not null check (char_length(action) <= 80),
  resource_type text not null check (char_length(resource_type) <= 40),
  resource_id text,
  outcome text not null check (outcome in ('success','denied','error')),
  created_at timestamptz not null default now()
);
create index audit_actor_idx on public.audit_events (actor_id, created_at desc);

-- ---------------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.user_settings enable row level security;
alter table public.admin_users enable row level security;
alter table public.incidents enable row level security;
alter table public.checks enable row level security;
alter table public.evidence_items enable row level security;
alter table public.incident_events enable row level security;
alter table public.caseworker_sessions enable row level security;
alter table public.threat_advisories enable row level security;
alter table public.intelligence_observations enable row level security;
alter table public.family_groups enable row level security;
alter table public.family_memberships enable row level security;
alter table public.family_invitations enable row level security;
alter table public.user_consents enable row level security;
alter table public.audit_events enable row level security;

-- Profiles & settings: owner only.
create policy profiles_select_own on public.profiles for select to authenticated using (id = auth.uid());
create policy profiles_insert_own on public.profiles for insert to authenticated with check (id = auth.uid());
create policy profiles_update_own on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy settings_select_own on public.user_settings for select to authenticated using (user_id = auth.uid());
create policy settings_insert_own on public.user_settings for insert to authenticated with check (user_id = auth.uid());
create policy settings_update_own on public.user_settings for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
-- admin_users: no policies => no client access at all.

-- Incidents: owner only (family members see summaries via functions, never rows).
create policy incidents_all_own on public.incidents for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());

create policy checks_all_own on public.checks for all to authenticated
  using (owner_id = auth.uid())
  with check (owner_id = auth.uid() and (incident_id is null or exists (select 1 from public.incidents i where i.id = incident_id and i.owner_id = auth.uid())));

create policy evidence_select_own on public.evidence_items for select to authenticated using (owner_id = auth.uid());
create policy evidence_insert_own on public.evidence_items for insert to authenticated
  with check (owner_id = auth.uid() and exists (select 1 from public.incidents i where i.id = incident_id and i.owner_id = auth.uid()));
create policy evidence_update_own on public.evidence_items for update to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy evidence_delete_own on public.evidence_items for delete to authenticated using (owner_id = auth.uid());

-- Timeline is append-only for clients.
create policy events_select_own on public.incident_events for select to authenticated
  using (exists (select 1 from public.incidents i where i.id = incident_id and i.owner_id = auth.uid()));
create policy events_insert_own on public.incident_events for insert to authenticated
  with check (actor_id = auth.uid() and exists (select 1 from public.incidents i where i.id = incident_id and i.owner_id = auth.uid()));

create policy caseworker_all_own on public.caseworker_sessions for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());

-- Advisories are public reference data; writes only via service role.
create policy advisories_read_all on public.threat_advisories for select to anon, authenticated using (true);
-- intelligence_observations: no client policies (service role only).

-- Family
create or replace function public.is_family_group_member(gid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.family_memberships m
    where m.group_id = gid and m.user_id = auth.uid() and m.revoked_at is null and m.consented_at is not null
  );
$$;

create policy family_groups_owner_all on public.family_groups for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy family_groups_member_select on public.family_groups for select to authenticated using (public.is_family_group_member(id));

create policy memberships_select on public.family_memberships for select to authenticated
  using (user_id = auth.uid() or exists (select 1 from public.family_groups g where g.id = group_id and g.owner_id = auth.uid()));
create policy memberships_revoke on public.family_memberships for update to authenticated
  using (user_id = auth.uid() or exists (select 1 from public.family_groups g where g.id = group_id and g.owner_id = auth.uid()))
  with check (user_id = auth.uid() or exists (select 1 from public.family_groups g where g.id = group_id and g.owner_id = auth.uid()));

create policy invitations_owner_select on public.family_invitations for select to authenticated
  using (exists (select 1 from public.family_groups g where g.id = group_id and g.owner_id = auth.uid()));
create policy invitations_owner_insert on public.family_invitations for insert to authenticated
  with check (invited_by = auth.uid() and exists (select 1 from public.family_groups g where g.id = group_id and g.owner_id = auth.uid()));
create policy invitations_owner_update on public.family_invitations for update to authenticated
  using (exists (select 1 from public.family_groups g where g.id = group_id and g.owner_id = auth.uid()));

create policy consents_own on public.user_consents for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

create policy audit_insert_own on public.audit_events for insert to authenticated with check (actor_id = auth.uid());
create policy audit_select_own on public.audit_events for select to authenticated using (actor_id = auth.uid());

-- Column-level privileges: clients may only change the columns they own.
revoke update on public.family_memberships from authenticated;
grant update (revoked_at) on public.family_memberships to authenticated;
revoke update on public.family_invitations from authenticated;
grant update (revoked_at) on public.family_invitations to authenticated;
revoke update on public.evidence_items from authenticated;
grant update (deleted_at) on public.evidence_items to authenticated;
revoke update, delete on public.audit_events from authenticated;
revoke update, delete on public.incident_events from authenticated;
-- Clients cannot insert memberships directly; joining happens through accept_family_invitation().
revoke insert on public.family_memberships from authenticated;

-- Owner gets an owner membership automatically.
create or replace function public.family_group_owner_membership() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.family_memberships (group_id, user_id, role, scopes, consented_at)
  values (new.id, new.owner_id, 'owner', '{}', now());
  return new;
end $$;
create trigger family_group_owner_membership after insert on public.family_groups
  for each row execute function public.family_group_owner_membership();

-- Accept an invitation: validates token, records consent, creates membership, audits.
create or replace function public.accept_family_invitation(invite_token text) returns uuid
language plpgsql security definer set search_path = public as $$
declare
  inv public.family_invitations;
  mid uuid;
  uid uuid := auth.uid();
begin
  if uid is null then raise exception 'not authenticated' using errcode = '42501'; end if;
  select * into inv from public.family_invitations
   where token_hash = encode(sha256(convert_to(invite_token, 'UTF8')), 'hex')
   for update;
  if not found or inv.revoked_at is not null or inv.accepted_at is not null or inv.expires_at < now() then
    insert into public.audit_events (actor_id, action, resource_type, resource_id, outcome) values (uid, 'family.accept_invitation', 'family_invitation', null, 'denied');
    raise exception 'invitation invalid or expired' using errcode = '22023';
  end if;
  if inv.invited_by = uid then raise exception 'cannot accept your own invitation' using errcode = '22023'; end if;
  insert into public.family_memberships (group_id, user_id, role, scopes, consented_at)
  values (inv.group_id, uid, inv.role, inv.scopes, now())
  on conflict (group_id, user_id) do update set role = excluded.role, scopes = excluded.scopes, consented_at = now(), revoked_at = null
  returning id into mid;
  update public.family_invitations set accepted_by = uid, accepted_at = now() where id = inv.id;
  insert into public.user_consents (user_id, purpose, version) values (uid, 'family_sharing', 'family-v1');
  insert into public.audit_events (actor_id, action, resource_type, resource_id, outcome) values (uid, 'family.accept_invitation', 'family_membership', mid::text, 'success');
  return mid;
end $$;

-- Minimal, consented summary for the group owner. Never returns message content.
create or replace function public.family_member_summaries(gid uuid)
returns table (membership_id uuid, user_id uuid, display_name text, role text, scopes text[], high_risk_checks_30d integer, last_high_risk_at timestamptz, open_incidents integer)
language sql stable security definer set search_path = public as $$
  select m.id, m.user_id, coalesce(p.display_name, ''), m.role, m.scopes,
    case when 'high_risk_alerts' = any(m.scopes) then (select count(*)::int from public.checks c where c.owner_id = m.user_id and c.verdict = 'likely_malicious' and c.created_at > now() - interval '30 days') end,
    case when 'high_risk_alerts' = any(m.scopes) then (select max(c.created_at) from public.checks c where c.owner_id = m.user_id and c.verdict = 'likely_malicious') end,
    case when 'incident_status' = any(m.scopes) then (select count(*)::int from public.incidents i where i.owner_id = m.user_id and i.status <> 'resolved') end
  from public.family_memberships m
  join public.family_groups g on g.id = m.group_id
  left join public.profiles p on p.id = m.user_id
  where m.group_id = gid and g.owner_id = auth.uid() and m.user_id <> auth.uid()
    and m.consented_at is not null and m.revoked_at is null;
$$;

-- Retention: delete checks past their expiry (schedule with pg_cron or a Supabase scheduled function).
create or replace function public.purge_expired_checks() returns integer
language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  delete from public.checks where expires_at < now();
  get diagnostics n = row_count;
  return n;
end $$;
revoke execute on function public.purge_expired_checks() from public;

-- ---------------------------------------------------------------------------
-- Storage: private evidence bucket, objects scoped to "<user id>/..."
-- ---------------------------------------------------------------------------
insert into storage.buckets (id, name, public) values ('evidence', 'evidence', false) on conflict (id) do nothing;

create policy evidence_objects_select_own on storage.objects for select to authenticated
  using (bucket_id = 'evidence' and (storage.foldername(name))[1] = auth.uid()::text);
create policy evidence_objects_insert_own on storage.objects for insert to authenticated
  with check (bucket_id = 'evidence' and (storage.foldername(name))[1] = auth.uid()::text);
create policy evidence_objects_delete_own on storage.objects for delete to authenticated
  using (bucket_id = 'evidence' and (storage.foldername(name))[1] = auth.uid()::text);
