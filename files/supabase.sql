-- ============================================================
-- سجل متابعة القرآن — Supabase SQL (شغّله كاملاً في SQL Editor)
-- كلمة السر مشفّرة (bcrypt) داخل الجدول، والتحقق يتم داخل قاعدة البيانات.
-- بعد الدخول يصدر رمز جلسة عشوائي، ويُحفظ منه هاش SHA-256 فقط في الجدول.
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.quran_app_accounts (
  username   text primary key,
  password   text not null,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

-- أعمدة الجلسة وحماية التخمين
alter table public.quran_app_accounts
  add column if not exists session_token_hash text,
  add column if not exists session_expires    timestamptz,
  add column if not exists failed_attempts    int not null default 0,
  add column if not exists locked_until       timestamptz;

alter table public.quran_app_accounts enable row level security;
revoke all on public.quran_app_accounts from anon, authenticated;

-- حذف النسخ القديمة (تغيّر معنى المعاملات)
drop function if exists public.login_quran_account(text, text);
drop function if exists public.save_quran_account(text, text, jsonb);
drop function if exists public.upsert_quran_account(text, text);
drop function if exists public.resume_quran_session(text, text);
drop function if exists public.logout_quran_account(text, text);

-- 1) تسجيل الدخول: يعيد {ok, token, data} أو {ok:false, locked}
create function public.login_quran_account(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  rec public.quran_app_accounts%rowtype;
  v_token text;
begin
  select * into rec from public.quran_app_accounts where username = p_username for update;
  if not found then
    return jsonb_build_object('ok', false, 'locked', false);
  end if;

  if rec.locked_until is not null and rec.locked_until > now() then
    return jsonb_build_object('ok', false, 'locked', true);
  end if;

  if rec.password = crypt(p_password, rec.password) then
    v_token := encode(gen_random_bytes(32), 'hex');
    update public.quran_app_accounts
       set session_token_hash = encode(digest(v_token, 'sha256'), 'hex'),
           session_expires    = now() + interval '30 days',
           failed_attempts    = 0,
           locked_until       = null
     where username = p_username;
    return jsonb_build_object('ok', true, 'token', v_token, 'data', coalesce(rec.data, '{}'::jsonb));
  end if;

  -- كلمة سر خاطئة: 5 محاولات ثم قفل 15 دقيقة
  update public.quran_app_accounts
     set failed_attempts = case when failed_attempts + 1 >= 5 then 0 else failed_attempts + 1 end,
         locked_until    = case when failed_attempts + 1 >= 5 then now() + interval '15 minutes' else null end
   where username = p_username;
  return jsonb_build_object('ok', false, 'locked', false);
end;
$$;

-- 2) استئناف الجلسة بالرمز: يعيد data أو null
create function public.resume_quran_session(p_username text, p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare v_data jsonb;
begin
  select data into v_data
    from public.quran_app_accounts
   where username = p_username
     and session_token_hash = encode(digest(p_token, 'sha256'), 'hex')
     and session_expires > now();
  if not found then return null; end if;
  return coalesce(v_data, '{}'::jsonb);
end;
$$;

-- 3) الحفظ بالرمز: يعيد true أو false
create function public.save_quran_account(p_username text, p_token text, p_data jsonb)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  update public.quran_app_accounts
     set data = p_data, updated_at = now()
   where username = p_username
     and session_token_hash = encode(digest(p_token, 'sha256'), 'hex')
     and session_expires > now();
  return found;
end;
$$;

-- 4) تسجيل الخروج: إبطال الرمز
create function public.logout_quran_account(p_username text, p_token text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  update public.quran_app_accounts
     set session_token_hash = null, session_expires = null
   where username = p_username
     and session_token_hash = encode(digest(p_token, 'sha256'), 'hex');
end;
$$;

-- 5) إنشاء حساب / تغيير كلمة السر (من SQL Editor فقط) — يُبطل أي جلسة قائمة
create function public.upsert_quran_account(p_username text, p_password text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  insert into public.quran_app_accounts (username, password)
  values (p_username, crypt(p_password, gen_salt('bf')))
  on conflict (username) do update
    set password = crypt(p_password, gen_salt('bf')),
        session_token_hash = null, session_expires = null,
        failed_attempts = 0, locked_until = null;
end;
$$;

-- حصر التنفيذ على السيرفر (service_role) فقط
revoke execute on function public.login_quran_account(text, text)       from public, anon, authenticated;
revoke execute on function public.resume_quran_session(text, text)      from public, anon, authenticated;
revoke execute on function public.save_quran_account(text, text, jsonb) from public, anon, authenticated;
revoke execute on function public.logout_quran_account(text, text)      from public, anon, authenticated;
revoke execute on function public.upsert_quran_account(text, text)      from public, anon, authenticated;

grant execute on function public.login_quran_account(text, text)       to service_role;
grant execute on function public.resume_quran_session(text, text)      to service_role;
grant execute on function public.save_quran_account(text, text, jsonb) to service_role;
grant execute on function public.logout_quran_account(text, text)      to service_role;

-- إنشاء الحساب (غيّر كلمة السر):
-- select public.upsert_quran_account('admin', 'ضع-كلمة-سر-قوية-هنا');
