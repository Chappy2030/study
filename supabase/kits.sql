-- Class kits (2026-12-14): anyone signed in can share a deck as a kit for a class.
-- Kits made by an admin are pinned at the top. Run after admin.sql.
--   owner  : who made it. Set by the database, never by the browser.
--   subject: the class it's for (empty = any class).
--   pinned : only an admin can set it; the app pins every kit an admin shares.

alter table public.study_shared add column if not exists owner uuid references auth.users(id) on delete cascade;
alter table public.study_shared add column if not exists subject text not null default '' check (char_length(subject) <= 80);
alter table public.study_shared add column if not exists pinned boolean not null default false;

-- every kit that exists so far was made by the admin
update public.study_shared set pinned = true, owner = '9d66ff43-70fd-4587-bac4-334e8a45a401' where owner is null;

create or replace function private.study_kit_guard() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'INSERT' then
    new.owner := (select auth.uid());
    if not (select private.is_study_admin()) then new.pinned := false; end if;
  else
    new.owner := old.owner;                       -- a kit never changes hands
    if not (select private.is_study_admin()) then new.pinned := old.pinned; end if;
  end if;
  return new;
end $$;
revoke all on function private.study_kit_guard() from public;
create trigger study_shared_guard before insert or update on public.study_shared
  for each row execute function private.study_kit_guard();

-- change the admin-only rules in place
alter policy "admin adds shared" on public.study_shared
  with check (owner = (select auth.uid()));
alter policy "admin changes shared" on public.study_shared
  using (owner = (select auth.uid()) or (select private.is_study_admin()))
  with check (owner = (select auth.uid()) or (select private.is_study_admin()));
alter policy "admin removes shared" on public.study_shared
  using (owner = (select auth.uid()) or (select private.is_study_admin()));
alter policy "admin adds shared"    on public.study_shared rename to "signed in adds own kit";
alter policy "admin changes shared" on public.study_shared rename to "owner or admin changes kit";
alter policy "admin removes shared" on public.study_shared rename to "owner or admin removes kit";
-- same 2-step rule as study_state: someone with 2-step turned on has to have used it
create policy "kits need required aal" on public.study_shared
  as restrictive for all to authenticated
  using (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()))
  with check (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()));
