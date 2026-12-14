-- Study admin features. Run once in the Supabase SQL editor (after schema.sql).
-- Admins are listed in public.study_admins; only SQL (service role / dashboard) can change that list.
-- Admin powers only work in a 2-step (aal2) session.

create table if not exists public.study_admins (
  user_id uuid primary key references auth.users (id) on delete cascade,
  added_at timestamptz not null default now()
);
alter table public.study_admins enable row level security;
alter table public.study_admins force row level security;
-- No grants and no policies: nobody can read or change this table through the API.

create or replace function private.is_study_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.study_admins a where a.user_id = (select auth.uid()))
     and coalesce((select auth.jwt() ->> 'aal'), '') = 'aal2';
$$;
revoke all on function private.is_study_admin() from public;
grant execute on function private.is_study_admin() to authenticated;

-- Lets the page know whether to show the Admin tab (the server checks again on every action).
create or replace function public.study_am_admin() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'listed', exists (select 1 from public.study_admins a where a.user_id = (select auth.uid())),
    'active', (select private.is_study_admin()));
$$;
revoke all on function public.study_am_admin() from public, anon;
grant execute on function public.study_am_admin() to authenticated;

-- Admins can read, change and wipe every account's study data.
create policy "admin reads all study"   on public.study_state for select to authenticated using ((select private.is_study_admin()));
create policy "admin writes all study"  on public.study_state for update to authenticated using ((select private.is_study_admin())) with check ((select private.is_study_admin()));
create policy "admin creates any study" on public.study_state for insert to authenticated with check ((select private.is_study_admin()));
create policy "admin deletes any study" on public.study_state for delete to authenticated using ((select private.is_study_admin()));

-- Every account, for the admin list (admins only).
create or replace function public.study_admin_users()
returns table (user_id uuid, email text, username text, created_at timestamptz, last_sign_in_at timestamptz, data jsonb, updated_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not (select private.is_study_admin()) then
    raise exception 'not_admin' using errcode = '42501';
  end if;
  return query
    select u.id, u.email::text, (u.raw_user_meta_data ->> 'username')::text, u.created_at, u.last_sign_in_at, s.data, s.updated_at
    from auth.users u left join public.study_state s on s.user_id = u.id
    order by s.updated_at desc nulls last, u.created_at desc;
end $$;
revoke all on function public.study_admin_users() from public, anon;
grant execute on function public.study_admin_users() to authenticated;

-- Shared decks: every signed-in account can read them; only admins can publish, change or remove.
create table if not exists public.study_shared (
  id         text primary key check (char_length(id) between 1 and 80),
  data       jsonb not null check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 2000000),
  updated_at timestamptz not null default now()
);
alter table public.study_shared enable row level security;
alter table public.study_shared force row level security;
grant select, insert, update, delete on public.study_shared to authenticated;
create policy "anyone signed in reads shared" on public.study_shared for select to authenticated using (true);
create policy "admin adds shared"    on public.study_shared for insert to authenticated with check ((select private.is_study_admin()));
create policy "admin changes shared" on public.study_shared for update to authenticated using ((select private.is_study_admin())) with check ((select private.is_study_admin()));
create policy "admin removes shared" on public.study_shared for delete to authenticated using ((select private.is_study_admin()));
create trigger study_shared_touch before insert or update on public.study_shared
  for each row execute function public.study_touch();

-- Announcement banner: everyone (even signed out) can read; only admins can post or clear.
create table if not exists public.study_news (
  id         text primary key check (id = 'main'),
  message    text not null check (char_length(message) between 1 and 500),
  updated_at timestamptz not null default now()
);
alter table public.study_news enable row level security;
alter table public.study_news force row level security;
grant select on public.study_news to anon, authenticated;
grant insert, update, delete on public.study_news to authenticated;
create policy "everyone reads news" on public.study_news for select to anon, authenticated using (true);
create policy "admin posts news"    on public.study_news for insert to authenticated with check ((select private.is_study_admin()));
create policy "admin edits news"    on public.study_news for update to authenticated using ((select private.is_study_admin())) with check ((select private.is_study_admin()));
create policy "admin clears news"   on public.study_news for delete to authenticated using ((select private.is_study_admin()));
create trigger study_news_touch before insert or update on public.study_news
  for each row execute function public.study_touch();

-- To make an account an admin (run separately, after the account exists):
-- insert into public.study_admins (user_id)
--   select id from auth.users where raw_user_meta_data ->> 'username' = 'admin';

-- Finals schedule (2026-12-14): one shared list; everyone (even signed out) can read, only admins can add, change or remove.
create table if not exists public.study_finals (
  id         text primary key check (char_length(id) between 1 and 80),
  data       jsonb not null check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 20000),
  updated_at timestamptz not null default now()
);
alter table public.study_finals enable row level security;
alter table public.study_finals force row level security;
grant select on public.study_finals to anon, authenticated;
grant insert, update, delete on public.study_finals to authenticated;
create policy "everyone reads finals" on public.study_finals for select to anon, authenticated using (true);
create policy "admin adds finals"     on public.study_finals for insert to authenticated with check ((select private.is_study_admin()));
create policy "admin changes finals"  on public.study_finals for update to authenticated using ((select private.is_study_admin())) with check ((select private.is_study_admin()));
create policy "admin removes finals"  on public.study_finals for delete to authenticated using ((select private.is_study_admin()));
create trigger study_finals_touch before insert or update on public.study_finals
  for each row execute function public.study_touch();
