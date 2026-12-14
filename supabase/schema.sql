-- Study (study.chappy.fish): one row per account holding all decks, cards and stats as jsonb.
-- Shares the Money Thing login and project. Run once in the Supabase SQL editor. Safe to re-run.
-- Needs private.required_aal() from Money Thing's schema.sql (already in the project).

create table if not exists public.study_state (
  user_id    uuid primary key default auth.uid() references auth.users (id) on delete cascade,
  data       jsonb not null check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 5000000),
  updated_at timestamptz not null default now()
);

-- Row Level Security: nobody can read or write a row unless it is their own.
alter table public.study_state enable row level security;
alter table public.study_state force row level security;

revoke all on public.study_state from anon, authenticated;
grant select, insert, update, delete on public.study_state to authenticated;

drop policy if exists "read own study"   on public.study_state;
drop policy if exists "create own study" on public.study_state;
drop policy if exists "update own study" on public.study_state;
drop policy if exists "delete own study" on public.study_state;
drop policy if exists "study needs 2-step when enrolled" on public.study_state;

create policy "read own study"   on public.study_state for select to authenticated using ((select auth.uid()) = user_id);
create policy "create own study" on public.study_state for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "update own study" on public.study_state for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "delete own study" on public.study_state for delete to authenticated using ((select auth.uid()) = user_id);

-- Same rule as Money Thing: once an account has 2-step on, only 2-step sessions get in.
create policy "study needs 2-step when enrolled" on public.study_state
  as restrictive for all to authenticated
  using (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()))
  with check (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()));

-- Server-side timestamp.
create or replace function public.study_touch() returns trigger
language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists study_touch on public.study_state;
create trigger study_touch before insert or update on public.study_state
  for each row execute function public.study_touch();
