-- MapleLegends Boss Split v2 migration
-- Safe additive migration: preserves existing boss_runs rows.
create extension if not exists pgcrypto with schema extensions;

alter table public.boss_runs
  add column if not exists shares jsonb not null default '{}'::jsonb,
  add column if not exists updated_at timestamptz not null default now();

create table if not exists public.team_members (
  id uuid primary key default gen_random_uuid(),
  character_id text not null unique,
  display_name text not null default '',
  note text not null default '',
  created_at timestamptz not null default now()
);
alter table public.team_members enable row level security;
grant select on public.team_members to anon, authenticated;
drop policy if exists team_members_public_read on public.team_members;
create policy team_members_public_read on public.team_members
for select to anon, authenticated using (true);

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table if not exists private.boss_admin_credentials (
  role_id text primary key,
  password_hash text not null,
  updated_at timestamptz not null default now()
);
revoke all on private.boss_admin_credentials from public, anon, authenticated;

create table if not exists private.admin_login_attempts (
  role_id text primary key,
  failed_count integer not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);
revoke all on private.admin_login_attempts from public, anon, authenticated;

-- IMPORTANT: replace SET_A_NEW_PASSWORD with a new unique password before running.
insert into private.boss_admin_credentials(role_id,password_hash)
values ('linzbatman', extensions.crypt('SET_A_NEW_PASSWORD', extensions.gen_salt('bf')))
on conflict (role_id) do update
set password_hash=excluded.password_hash, updated_at=now();

create or replace function private.check_boss_admin(p_role_id text,p_password text)
returns boolean language plpgsql security definer
set search_path=pg_catalog,private,extensions
as $$
declare v_hash text; v_locked timestamptz; v_count integer;
begin
  if lower(coalesce(p_role_id,'')) <> 'linzbatman' then return false; end if;
  select locked_until,failed_count into v_locked,v_count
  from private.admin_login_attempts where role_id='linzbatman';
  if v_locked is not null and v_locked > now() then
    raise exception '登录尝试过多，请稍后再试';
  end if;
  select password_hash into v_hash from private.boss_admin_credentials where role_id='linzbatman';
  if v_hash is not null and extensions.crypt(coalesce(p_password,''),v_hash)=v_hash then
    insert into private.admin_login_attempts(role_id,failed_count,locked_until)
    values('linzbatman',0,null)
    on conflict(role_id) do update set failed_count=0,locked_until=null,updated_at=now();
    return true;
  end if;
  insert into private.admin_login_attempts(role_id,failed_count,locked_until)
  values('linzbatman',1,null)
  on conflict(role_id) do update
  set failed_count=private.admin_login_attempts.failed_count+1,
      locked_until=case when private.admin_login_attempts.failed_count+1 >= 5 then now()+interval '15 minutes' else null end,
      updated_at=now();
  return false;
end $$;

create or replace function public.verify_boss_admin(p_role_id text,p_password text)
returns boolean language sql security definer
set search_path=pg_catalog,private
as $$ select private.check_boss_admin(p_role_id,p_password) $$;

create or replace function public.admin_save_boss_run(
 p_role_id text,p_password text,p_run_date date,p_boss text,p_players jsonb,p_items jsonb,
 p_total_sold numeric,p_share_each numeric,p_shares jsonb default '{}'::jsonb,p_run_id uuid default null
) returns uuid language plpgsql security definer
set search_path=pg_catalog,public,private,extensions
as $$
declare v_id uuid;
begin
 if not private.check_boss_admin(p_role_id,p_password) then raise exception '管理员验证失败'; end if;
 if p_run_id is null then
  insert into public.boss_runs(run_date,boss,players,items,total_sold,share_each,shares)
  values(p_run_date,p_boss,p_players,p_items,p_total_sold,p_share_each,coalesce(p_shares,'{}'::jsonb))
  returning id into v_id;
 else
  update public.boss_runs set run_date=p_run_date,boss=p_boss,players=p_players,items=p_items,
   total_sold=p_total_sold,share_each=p_share_each,shares=coalesce(p_shares,'{}'::jsonb),updated_at=now()
  where id=p_run_id returning id into v_id;
  if v_id is null then raise exception '找不到要修改的场次'; end if;
 end if;
 return v_id;
end $$;

create or replace function public.admin_delete_boss_run(p_role_id text,p_password text,p_run_id uuid)
returns void language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
begin
 if not private.check_boss_admin(p_role_id,p_password) then raise exception '管理员验证失败'; end if;
 delete from public.boss_runs where id=p_run_id;
end $$;

create or replace function public.admin_save_team_member(p_role_id text,p_password text,p_character_id text,p_display_name text,p_note text)
returns void language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
begin
 if not private.check_boss_admin(p_role_id,p_password) then raise exception '管理员验证失败'; end if;
 insert into public.team_members(character_id,display_name,note)
 values(trim(p_character_id),coalesce(p_display_name,''),coalesce(p_note,''))
 on conflict(character_id) do update set display_name=excluded.display_name,note=excluded.note;
end $$;

create or replace function public.admin_delete_team_member(p_role_id text,p_password text,p_character_id text)
returns void language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
begin
 if not private.check_boss_admin(p_role_id,p_password) then raise exception '管理员验证失败'; end if;
 delete from public.team_members where character_id=p_character_id;
end $$;

-- Direct writes are disabled; writes must go through password-checked RPCs.
revoke insert,update,delete on public.boss_runs from anon,authenticated;
revoke insert,update,delete on public.team_members from anon,authenticated;
grant select on public.boss_runs,public.team_members to anon,authenticated;

revoke all on function public.verify_boss_admin(text,text) from public;
revoke all on function public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric,jsonb,uuid) from public;
revoke all on function public.admin_delete_boss_run(text,text,uuid) from public;
revoke all on function public.admin_save_team_member(text,text,text,text,text) from public;
revoke all on function public.admin_delete_team_member(text,text,text) from public;
grant execute on function public.verify_boss_admin(text,text) to anon,authenticated;
grant execute on function public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric,jsonb,uuid) to anon,authenticated;
grant execute on function public.admin_delete_boss_run(text,text,uuid) to anon,authenticated;
grant execute on function public.admin_save_team_member(text,text,text,text,text) to anon,authenticated;
grant execute on function public.admin_delete_team_member(text,text,text) to anon,authenticated;
