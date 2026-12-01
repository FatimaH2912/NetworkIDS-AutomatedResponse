-- supabase_schema.sql
-- Paste this into the Supabase "SQL Editor" and run it once to create the tables.
-- Member 4 (backend) can change names, but then store.supabase.js must match.

create table if not exists alerts (
  alert_id             text primary key,
  schema_version       int,
  timestamp            timestamptz not null,
  source               text not null check (source in ('network', 'wazuh')),
  src_ip               text not null,
  dst_ips              jsonb not null default '[]',
  dst_ports            jsonb not null default '[]',
  protocol             text,
  event_count          int  not null default 0,
  failed_auths         int  not null default 0,
  bytes                bigint not null default 0,
  packets              bigint not null default 0,
  window_seconds       int,
  detection_confidence real not null check (detection_confidence between 0 and 1),
  hint                 text default '',
  description          text default ''
);
create index if not exists alerts_src_ip_idx on alerts (src_ip);

create table if not exists incidents (
  incident_id   text primary key,
  src_ip        text not null,
  attack_type   text not null,
  also_matched  jsonb not null default '[]',
  risk_score    int  not null check (risk_score between 0 and 100),
  risk_band     text not null,
  sources       jsonb not null default '[]',
  correlated    boolean not null default false,
  first_seen    timestamptz not null,
  last_seen     timestamptz not null,
  alert_ids     jsonb not null default '[]',   -- evidence: ids of the raw alerts
  summary       jsonb not null,                -- totals used for scoring
  factors       jsonb not null,                -- per-factor scores ("why this score")
  bonus         int  not null default 0,
  status        text not null default 'open'
                check (status in ('open', 'investigating', 'resolved', 'false_positive')),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);
create index if not exists incidents_score_idx on incidents (risk_score desc);

create table if not exists blocklist (
  id          bigint generated always as identity primary key,
  incident_id text,
  src_ip      text not null,
  status      text not null default 'requested',  -- requested -> active -> expired
  reason      text,
  expires_at  timestamptz,
  created_at  timestamptz not null default now()
);

create table if not exists audit_log (
  id          bigint generated always as identity primary key,
  action      text not null,
  incident_id text,
  src_ip      text,
  detail      text,
  at          timestamptz not null default now()
);

-- Row Level Security (needed for Test 7) is the job of Member 4/5 and the Auth
-- setup. The service-role key used by the backend bypasses it.
