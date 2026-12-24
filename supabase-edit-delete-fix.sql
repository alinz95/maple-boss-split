-- Safe additive schema repair for Boss save/edit/history.
-- Existing boss_runs rows are preserved.
alter table public.boss_runs
  add column if not exists shares jsonb not null default '{}'::jsonb;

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

-- Fix Boss run edit/delete ID type mismatch safely; accepts UUID, bigint, or text IDs.
drop function if exists public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric,jsonb,uuid);
drop function if exists public.admin_delete_boss_run(text,text,uuid);
create or replace function public.admin_save_boss_run(
 p_role_id text, p_password text, p_run_date date, p_boss text, p_players jsonb, p_items jsonb,
 p_total_sold numeric, p_share_each numeric, p_shares jsonb default '{}'::jsonb, p_run_id text default null
) returns text language plpgsql security definer
set search_path = ''
as $$
declare v_id text;
begin
 if not private.check_boss_admin(p_role_id,p_password) then raise exception '管理员验证失败 / Admin verification failed'; end if;
 if p_run_id is null or p_run_id = '' then
  insert into public.boss_runs(run_date,boss,players,items,total_sold,share_each,shares)
  values(p_run_date,p_boss,p_players,p_items,p_total_sold,p_share_each,coalesce(p_shares,'{}'::jsonb))
  returning id::text into v_id;
 else
  update public.boss_runs set run_date=p_run_date,boss=p_boss,players=p_players,items=p_items,
   total_sold=p_total_sold,share_each=p_share_each,shares=coalesce(p_shares,'{}'::jsonb)
  where id::text=p_run_id returning id::text into v_id;
  if v_id is null then raise exception '找不到要修改的场次 / Run not found'; end if;
 end if;
 return v_id;
end $$;
create or replace function public.admin_delete_boss_run(p_role_id text,p_password text,p_run_id text)
returns void language plpgsql security definer set search_path = '' as $$
begin
 if not private.check_boss_admin(p_role_id,p_password) then raise exception '管理员验证失败 / Admin verification failed'; end if;
 delete from public.boss_runs where id::text=p_run_id;
 if not found then raise exception '找不到要删除的场次 / Run not found'; end if;
end $$;
revoke all on function public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric,jsonb,text) from public;
revoke all on function public.admin_delete_boss_run(text,text,text) from public;
grant execute on function public.admin_save_boss_run(text,text,date,text,jsonb,jsonb,numeric,numeric,jsonb,text) to anon,authenticated;
grant execute on function public.admin_delete_boss_run(text,text,text) to anon,authenticated;

-- Track whether each Boss run's payout has been sent to party members.
alter table public.boss_runs
  add column if not exists payout_sent boolean not null default false;

create or replace function public.admin_set_payout_sent(
  p_role_id text, p_password text, p_run_id text, p_sent boolean
) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not private.check_boss_admin(p_role_id,p_password) then
    raise exception '管理员验证失败 / Admin verification failed';
  end if;
  update public.boss_runs set payout_sent = coalesce(p_sent,false)
  where id::text = p_run_id;
  if not found then raise exception '找不到该场次 / Run not found'; end if;
end $$;
revoke all on function public.admin_set_payout_sent(text,text,text,boolean) from public;
grant execute on function public.admin_set_payout_sent(text,text,text,boolean) to anon, authenticated;
