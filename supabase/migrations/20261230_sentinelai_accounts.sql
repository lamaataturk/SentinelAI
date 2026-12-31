-- SentinelAI accounts: profiles, roles, activation and audit history.
-- Run once in the Supabase dashboard: SQL Editor > New query > paste this whole file > Run.
-- It is safe to run again. No secret key is needed anywhere: the app only holds the publishable key and
-- every rule below is enforced by the database itself (row level security and checked functions).

create schema if not exists private;                    -- not reachable through the API
revoke all on schema private from public, anon, authenticated;

create table if not exists public.profiles (
    id uuid primary key references auth.users (id) on delete cascade,
    email text not null,
    full_name text not null default '' check (char_length(full_name) <= 80),
    role text not null default 'viewer' check (role in ('administrator', 'analyst', 'viewer')),
    is_active boolean not null default true,
    created_at timestamptz not null default now(),
    last_seen_at timestamptz
);

create table if not exists public.audit_log (
    id bigint generated always as identity primary key,
    at timestamptz not null default now(),
    actor uuid references auth.users (id) on delete set null,
    actor_email text not null,
    event text not null check (char_length(event) <= 40),
    detail text not null default '' check (char_length(detail) <= 300)
);
create index if not exists audit_log_at on public.audit_log (at desc);

-- ------------------------------------------------------------------ who is asking
create or replace function private.active_role() returns text
language sql stable security definer set search_path = '' as $$
    select role from public.profiles where id = (select auth.uid()) and is_active
$$;
create or replace function private.is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
    select coalesce(private.active_role() = 'administrator', false)
$$;
grant usage on schema private to authenticated;         -- the policies below call these two functions
revoke all on function private.active_role(), private.is_admin() from public;
grant execute on function private.active_role(), private.is_admin() to authenticated;

-- ------------------------------------------------------------------ every new account starts as Viewer
create or replace function private.on_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
    -- only the name is taken from what the person typed; a role sent with the registration is ignored
    insert into public.profiles (id, email, full_name)
    values (new.id, coalesce(new.email, ''), left(coalesce(new.raw_user_meta_data ->> 'full_name', ''), 80))
    on conflict (id) do nothing;
    return new;
end $$;
drop trigger if exists sentinelai_new_user on auth.users;
create trigger sentinelai_new_user after insert on auth.users for each row execute function private.on_new_user();

create or replace function private.on_email_change() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
    update public.profiles set email = coalesce(new.email, '') where id = new.id;
    return new;
end $$;
drop trigger if exists sentinelai_email_change on auth.users;
create trigger sentinelai_email_change after update of email on auth.users
    for each row when (old.email is distinct from new.email) execute function private.on_email_change();

insert into public.profiles (id, email, full_name)      -- accounts made before this script
select id, coalesce(email, ''), left(coalesce(raw_user_meta_data ->> 'full_name', ''), 80) from auth.users
on conflict (id) do nothing;

-- ------------------------------------------------------------------ row level security
alter table public.profiles enable row level security;
alter table public.audit_log enable row level security;
revoke all on public.profiles, public.audit_log from public, anon, authenticated;
grant select on public.profiles, public.audit_log to authenticated;
grant update (full_name) on public.profiles to authenticated;      -- never role or is_active

drop policy if exists "own profile, or all for an administrator" on public.profiles;
create policy "own profile, or all for an administrator" on public.profiles for select to authenticated
    using (id = (select auth.uid()) or (select private.is_admin()));
drop policy if exists "own name while active" on public.profiles;
create policy "own name while active" on public.profiles for update to authenticated
    using (id = (select auth.uid()) and is_active) with check (id = (select auth.uid()) and is_active);
drop policy if exists "administrators read the audit log" on public.audit_log;
create policy "administrators read the audit log" on public.audit_log for select to authenticated
    using ((select private.is_admin()));
-- no insert, update or delete policy: rows are written only by the functions below and nobody can edit them

-- ------------------------------------------------------------------ administrator actions
create or replace function public.admin_update_user(target uuid, new_role text default null, active boolean default null)
returns public.profiles language plpgsql security definer set search_path = '' as $$
declare
    before public.profiles;
    result public.profiles;
begin
    lock table public.profiles in share row exclusive mode;       -- two administrators cannot demote each other at once
    if not private.is_admin() then
        raise exception 'Only an administrator can change accounts.' using errcode = '42501';
    end if;
    if new_role is not null and new_role not in ('administrator', 'analyst', 'viewer') then
        raise exception 'Unknown role.' using errcode = '22023';
    end if;
    if target = auth.uid() then
        raise exception 'You cannot change your own role or deactivate yourself.' using errcode = '22023';
    end if;
    select * into before from public.profiles where id = target;
    if not found then
        raise exception 'This account does not exist.' using errcode = 'P0002';
    end if;
    update public.profiles set role = coalesce(new_role, role), is_active = coalesce(active, is_active)
        where id = target returning * into result;
    if before.role <> result.role then
        insert into public.audit_log (actor, actor_email, event, detail) select auth.uid(), p.email, 'role_changed',
            result.email || ': ' || before.role || ' to ' || result.role from public.profiles p where p.id = auth.uid();
    end if;
    if before.is_active <> result.is_active then
        insert into public.audit_log (actor, actor_email, event, detail) select auth.uid(), p.email,
            case when result.is_active then 'account_activated' else 'account_deactivated' end, result.email
            from public.profiles p where p.id = auth.uid();
    end if;
    return result;
end $$;

create or replace function public.log_event(event text, detail text default '') returns void
language plpgsql security definer set search_path = '' as $$
begin
    if private.active_role() is null or event not in ('login', 'logout', 'action', 'password_changed') then
        raise exception 'Not allowed.' using errcode = '42501';
    end if;
    insert into public.audit_log (actor, actor_email, event, detail)
        select auth.uid(), p.email, log_event.event, left(log_event.detail, 300) from public.profiles p where p.id = auth.uid();
    if event = 'login' then
        update public.profiles set last_seen_at = now() where id = auth.uid();
    end if;
end $$;
revoke all on function public.admin_update_user(uuid, text, boolean), public.log_event(text, text) from public, anon;
grant execute on function public.admin_update_user(uuid, text, boolean), public.log_event(text, text) to authenticated;

-- ------------------------------------------------------------------ first administrator
-- Register on the website first. Then run this ONE line in the SQL Editor with your own address:
--     select private.make_first_administrator('you@example.com');
-- It works only there (the project owner), and only while there is no active administrator.
create or replace function private.make_first_administrator(address text) returns text
language plpgsql set search_path = '' as $$
declare changed text;
begin
    if exists (select 1 from public.profiles where role = 'administrator' and is_active) then
        raise exception 'There is already an administrator. Ask them to change your role on the website.';
    end if;
    update public.profiles set role = 'administrator', is_active = true where lower(email) = lower(trim(address)) returning email into changed;
    if changed is null then
        raise exception 'No account with this address. Register on the website first.';
    end if;
    insert into public.audit_log (actor_email, event, detail) values (changed, 'first_administrator', 'set in the SQL Editor');
    return changed || ' is now the administrator.';
end $$;
revoke all on function private.make_first_administrator(text) from public, anon, authenticated;

notify pgrst, 'reload schema';
