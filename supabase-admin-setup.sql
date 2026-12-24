-- MapleLegends Boss split: secure password-gated admin RPC
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
create extension if not exists pgcrypto with schema extensions;

create table if not exists private.boss_admin_credentials (
  role_id text primary key,
  password_hash text not null,
  updated_at timestamptz not null default now()
);
revoke all on private.boss_admin_credentials from public, anon, authenticated;

-- Set a NEW password by replacing CHANGE_ME_WITH_A_NEW_LONG_PASSWORD below.
insert into private.boss_admin_credentials(role_id,password_hash)
values ('linzbatman', extensions.crypt('CHANGE_ME_WITH_A_NEW_LONG_PASSWORD', extensions.gen_salt('bf')))
on conflict (role_id) do update
set password_hash=excluded.password_hash, updated_at=now();

create or replace function public.admin_save_boss_run(
  p_role_id text, p_password text, p_run_date date, p_boss text,
  p_players jsonb, p_items jsonb, p_total_sold numeric, p_share_each numeric
) returns void
language plpgsql security definer
set search_path = pg_catalog, public, private, extensions
as $$
declare v_hash text;
begin
  if lower(coalesce(p_role_id,'')) <> 'linzbatman' then
    raise exception '管理员角色不正确';
  end if;
  select password_hash into v_hash from private.boss_admin_credentials where role_id='linzbatman';
  if v_hash is null or extensions.crypt(coalesce(p_password,''),v_hash) <> v_hash then
    raise exception '管理员密码错误';
  end if;
  insert into public.boss_runs(run_date,boss,players,items,total_sold,share_each)
  values(p_run_date,p_boss,p_players,p_items,p_total_sold,p_share_each);
end;
$$;

create or replace function public.admin_delete_boss_run(
  p_role_id text, p_password text, p_run_id uuid
) returns void
language plpgsql security definer
set search_path = pg_catalog, public, private, extensions
as $$
declare v_hash text;
begin
  if lower(coalesce(p_role_id,'')) <> 'linzbatman' then
    raise exception '管理员角色不正确';
  end if;
  select password_hash into v_hash from private.boss_admin_credentials where role_id='linzbatman';
  if v_hash is null or extensions.crypt(coalesce(p_password,''),v_hash) <> v_hash then
    raise exception '管理员密码错误';
  end if;
  delete from public.boss_runs where id=p_run_id;
end;
$$;

revoke all on function public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric) from public;
revoke all on function public.admin_delete_boss_run(text,text,uuid) from public;
grant execute on function public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric) to anon, authenticated;
grant execute on function public.admin_delete_boss_run(text,text,uuid) to anon, authenticated;
