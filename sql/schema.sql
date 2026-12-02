-- HoneyBell: complete schema for a FRESH Supabase project.
-- Paste this whole file into the SQL Editor and run it once.
-- It is safe to re-run: objects are created with "if not exists" / "or replace" / "drop ... if exists".
--
-- Already running an older copy? You do not need this file.

create extension if not exists pgcrypto;
create extension if not exists pg_cron;

-- =====================================================================
-- Tables
-- =====================================================================

create table if not exists public.tokens (
  id            uuid primary key default gen_random_uuid(),
  user_id       uuid not null references auth.users(id) on delete cascade,
  type          text not null default 'web_link'
                check (type in ('web_link','pixel','fake_login','env_file','pdf','api_key','dns','clone_detector','docx')),
  label         text not null check (char_length(label) between 1 and 100),
  note          text,
  token_key     text not null unique default encode(gen_random_bytes(16), 'hex'),  -- 128 bit
  active        boolean not null default true,
  allowed_hosts text[] not null default '{}',     -- clone detector: your own domains
  last_alert_at timestamptz,                      -- alert cooldown
  created_at    timestamptz not null default now()
);

create table if not exists public.hits (
  id             bigint generated always as identity primary key,
  token_id       uuid not null references public.tokens(id) on delete cascade,
  ip             inet,
  user_agent     text,
  country        text,
  referrer       text,
  headers        jsonb,
  is_preview     boolean not null default false,
  hit_at         timestamptz not null default now(),
  city           text,
  region         text,
  lat            double precision,
  lng            double precision,
  asn            text,
  isp            text,
  is_proxy       boolean,
  is_hosting     boolean,
  is_mobile      boolean,
  threat_score   int check (threat_score between 0 and 100),
  threat_reasons text[],
  seen_host      text,                            -- clone detector: the unauthorized domain
  event          text                             -- fake .env: 'fetch' or 'use'
);

create table if not exists public.alert_settings (
  user_id           uuid primary key references auth.users(id) on delete cascade,
  telegram_chat_id  text,
  email             text,
  cooldown_minutes  int not null default 5 check (cooldown_minutes between 0 and 1440),
  updated_at        timestamptz not null default now()
);

-- Server-side only tables (RLS on, no policies)
create table if not exists public.telegram_link_codes (
  code        text primary key,
  user_id     uuid not null references auth.users(id) on delete cascade,
  expires_at  timestamptz not null
);

create table if not exists public.activity (
  user_id      uuid primary key references auth.users(id) on delete cascade,
  last_seen_at timestamptz not null default now(),
  keep         boolean not null default false     -- true = never auto-delete
);

create table if not exists public.guard (
  id         int primary key default 1 check (id = 1),
  blocked    boolean not null default false,
  db_bytes   bigint,
  checked_at timestamptz
);
insert into public.guard (id) values (1) on conflict do nothing;

-- =====================================================================
-- Indexes
-- =====================================================================
create index if not exists tokens_user_idx      on public.tokens(user_id);
create index if not exists hits_token_time_idx  on public.hits(token_id, hit_at desc);
create index if not exists hits_time_idx        on public.hits(hit_at);
create index if not exists hits_ip_idx          on public.hits(ip);

-- =====================================================================
-- Row Level Security
-- =====================================================================
alter table public.tokens              enable row level security;
alter table public.hits                enable row level security;
alter table public.alert_settings      enable row level security;
alter table public.telegram_link_codes enable row level security;
alter table public.activity            enable row level security;
alter table public.guard               enable row level security;

drop policy if exists "tokens_select_own" on public.tokens;
drop policy if exists "tokens_insert_own" on public.tokens;
drop policy if exists "tokens_update_own" on public.tokens;
drop policy if exists "tokens_delete_own" on public.tokens;
create policy "tokens_select_own" on public.tokens for select using (auth.uid() = user_id);
create policy "tokens_insert_own" on public.tokens for insert with check (auth.uid() = user_id);
create policy "tokens_update_own" on public.tokens for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "tokens_delete_own" on public.tokens for delete using (auth.uid() = user_id);

-- Hits are written only by the Edge Function (service_role), never by the browser
drop policy if exists "hits_select_own" on public.hits;
drop policy if exists "hits_delete_own" on public.hits;
create policy "hits_select_own" on public.hits for select using (
  exists (select 1 from public.tokens t where t.id = hits.token_id and t.user_id = auth.uid())
);
create policy "hits_delete_own" on public.hits for delete using (
  exists (select 1 from public.tokens t where t.id = hits.token_id and t.user_id = auth.uid())
);

drop policy if exists "settings_select_own" on public.alert_settings;
drop policy if exists "settings_insert_own" on public.alert_settings;
drop policy if exists "settings_update_own" on public.alert_settings;
create policy "settings_select_own" on public.alert_settings for select using (auth.uid() = user_id);
create policy "settings_insert_own" on public.alert_settings for insert with check (auth.uid() = user_id);
create policy "settings_update_own" on public.alert_settings for update using (auth.uid() = user_id) with check (auth.uid() = user_id);

revoke all on public.telegram_link_codes, public.activity, public.guard from anon, authenticated;

-- Live updates for the dashboard
do $$
begin
  alter publication supabase_realtime add table public.hits;
exception when duplicate_object then null;
end $$;

-- =====================================================================
-- Attackers: hits grouped by IP (security_invoker keeps RLS in force)
-- =====================================================================
create or replace view public.attackers
with (security_invoker = true) as
select
  h.ip,
  count(*)                   as hit_count,
  count(distinct h.token_id) as bait_count,
  max(h.threat_score)        as max_score,
  min(h.hit_at)              as first_seen,
  max(h.hit_at)              as last_seen,
  max(h.country)             as country,
  max(h.city)                as city,
  max(h.isp)                 as isp
from public.hits h
where h.ip is not null and h.is_preview = false and h.seen_host is null
group by h.ip;

-- =====================================================================
-- Functions
-- =====================================================================

-- New account: settings row + activity row
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  insert into public.alert_settings (user_id, email) values (new.id, new.email);
  insert into public.activity (user_id) values (new.id);
  return new;
end;
$$;

-- One-time code for "Connect Telegram" (valid 10 minutes)
create or replace function public.create_telegram_link()
returns text
language plpgsql
security definer set search_path = ''
as $$
declare v_code text;
begin
  if auth.uid() is null then raise exception 'not authenticated'; end if;
  delete from public.telegram_link_codes where user_id = auth.uid() or expires_at < now();
  v_code := replace(gen_random_uuid()::text, '-', '');
  insert into public.telegram_link_codes (code, user_id, expires_at)
  values (v_code, auth.uid(), now() + interval '10 minutes');
  return v_code;
end;
$$;

-- Heartbeat from the website while it is open
create or replace function public.touch_session()
returns void
language sql
security definer set search_path = ''
as $$
  insert into public.activity (user_id) values (auth.uid())
  on conflict (user_id) do update set last_seen_at = now();
$$;

-- "Delete my account": cascades to tokens, hits, settings, codes
create or replace function public.delete_my_account()
returns void
language plpgsql
security definer set search_path = ''
as $$
begin
  if auth.uid() is null then raise exception 'not authenticated'; end if;
  delete from auth.users where id = auth.uid();
end;
$$;

-- At most 10 baits per account
create or replace function public.limit_tokens()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  if (select count(*) from public.tokens where user_id = new.user_id) >= 10 then
    raise exception 'Bait limit reached (10 per account)';
  end if;
  return new;
end;
$$;

-- Emergency brake: pause recording at 400 MB, resume below 380 MB
create or replace function public.refresh_guard()
returns void
language plpgsql
security definer set search_path = ''
as $$
declare v_size bigint := pg_database_size(current_database());
begin
  update public.guard
  set db_bytes   = v_size,
      checked_at = now(),
      blocked    = case
                     when v_size > 400::bigint * 1024 * 1024 then true
                     when v_size < 380::bigint * 1024 * 1024 then false
                     else blocked
                   end
  where id = 1;
end;
$$;

-- Rate limits: per-token burst, per-account hourly cap, and the brake
create or replace function public.can_record_hit(p_token uuid, p_max int default 30)
returns boolean
language plpgsql
security definer set search_path = ''
as $$
declare
  v_user uuid;
  v_n    int;
begin
  if coalesce((select blocked from public.guard where id = 1), false) then
    return false;
  end if;

  select user_id into v_user from public.tokens where id = p_token;
  if v_user is null then return false; end if;

  select count(*) into v_n from public.hits
  where token_id = p_token and hit_at > now() - interval '1 minute';
  if v_n >= p_max then return false; end if;

  select count(*) into v_n
  from public.hits h join public.tokens t on t.id = h.token_id
  where t.user_id = v_user and h.hit_at > now() - interval '1 hour';
  return v_n < 200;
end;
$$;

-- Hourly housekeeping
create or replace function public.run_housekeeping()
returns void
language plpgsql
security definer set search_path = ''
as $$
begin
  -- idle for 24 hours
  delete from auth.users u using public.activity a
  where a.user_id = u.id and not a.keep and a.last_seen_at < now() - interval '24 hours';

  -- hard maximum age: 14 days
  delete from auth.users u using public.activity a
  where a.user_id = u.id and not a.keep and u.created_at < now() - interval '14 days';

  -- keep only the 150 most recently used accounts
  delete from auth.users
  where id in (
    select user_id from public.activity where not keep
    order by last_seen_at desc offset 150
  );

  -- keep only the newest 300 hits per account
  delete from public.hits h
  using (
    select x.id from (
      select h2.id,
             row_number() over (partition by t.user_id order by h2.hit_at desc) as rn
      from public.hits h2 join public.tokens t on t.id = h2.token_id
    ) x where x.rn > 300
  ) old
  where h.id = old.id;
end;
$$;

-- Who may call what
revoke execute on function public.create_telegram_link() from public, anon;
revoke execute on function public.touch_session()        from public, anon;
revoke execute on function public.delete_my_account()    from public, anon;
grant  execute on function public.create_telegram_link() to authenticated;
grant  execute on function public.touch_session()        to authenticated;
grant  execute on function public.delete_my_account()    to authenticated;
revoke execute on function public.can_record_hit(uuid, int) from public, anon, authenticated;
revoke execute on function public.refresh_guard()           from public, anon, authenticated;
revoke execute on function public.run_housekeeping()        from public, anon, authenticated;

-- =====================================================================
-- Triggers
-- =====================================================================
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

drop trigger if exists tokens_limit on public.tokens;
create trigger tokens_limit
  before insert on public.tokens
  for each row execute function public.limit_tokens();

-- =====================================================================
-- Schedules
-- =====================================================================
select cron.schedule('purge-old-hits', '0 3 * * *',
  $$ delete from public.hits where hit_at < now() - interval '30 days' $$);
select cron.schedule('purge-inactive-accounts', '15 * * * *', 'select public.run_housekeeping()');
select cron.schedule('refresh-guard', '*/5 * * * *', 'select public.refresh_guard()');

select public.refresh_guard();

-- To keep YOUR account forever, run this separately with your email:
-- update public.activity set keep = true
--   where user_id = (select id from auth.users where email = 'YOUR_EMAIL');
