-- Maple Boss Ledger: reset application data
-- WARNING: This permanently deletes all Boss run history and team member records.
-- It intentionally keeps admin_users and authentication functions so the admin login remains usable.

begin;
delete from public.boss_runs;
delete from public.team_members;
commit;
