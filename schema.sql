-- Idempotent: safe to run on every deploy (npm run migrate).

create table if not exists projects (
  id            text primary key check (id ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name          text not null,
  redirect_urls text[] not null default '{}',
  created_at    timestamptz not null default now()
);

create table if not exists users (
  id             uuid primary key default gen_random_uuid(),
  email          text not null unique check (email = lower(email)),
  email_verified boolean not null default false,
  password_hash  text,                       -- null for OAuth-only accounts
  name           text,
  avatar_url     text,
  created_at     timestamptz not null default now()
);

create table if not exists identities (
  provider         text not null check (provider in ('github', 'google')),
  provider_user_id text not null,
  user_id          uuid not null references users on delete cascade,
  created_at       timestamptz not null default now(),
  primary key (provider, provider_user_id)
);

create table if not exists user_projects (
  user_id    uuid not null references users on delete cascade,
  project_id text not null references projects on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, project_id)
);

create table if not exists refresh_tokens (
  token_hash text primary key,
  user_id    uuid not null references users on delete cascade,
  project_id text not null references projects on delete cascade,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists refresh_tokens_user_project on refresh_tokens (user_id, project_id);

-- One-time tokens: email verification, password reset, OAuth code exchange.
create table if not exists one_time_tokens (
  token_hash text primary key,
  purpose    text not null check (purpose in ('verify_email', 'reset_password', 'oauth_code')),
  user_id    uuid not null references users on delete cascade,
  project_id text references projects on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table if not exists rate_limits (
  key      text primary key,
  hits     int not null,
  reset_at timestamptz not null
);
