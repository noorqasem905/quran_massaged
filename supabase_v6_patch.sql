-- ============================================================
-- v6: إيقاف الطالب + الحساب المخفي + عدالة نقاط الامتياز
-- يُنفَّذ بعد v4 (supabase.sql). يغني عن v5. آمن لإعادة التشغيل.
-- التشغيل نفسه لا يعدّل أي شيء في quran_app_data.
-- تنبيه: إن أعدت تشغيل supabase.sql أو v5 لاحقاً فأعد تشغيل هذا الملف بعده.
-- ============================================================
begin;

alter table public.quran_app_accounts
  add column if not exists is_suspended boolean not null default false;

-- هل الطالب موقوف في بيانات الحلقة؟
create or replace function public.quran_student_suspended(p_data jsonb, p_student_id text)
returns boolean language sql immutable set search_path = public as $$
  select exists (
    select 1 from jsonb_array_elements(coalesce(p_data -> 'students', '[]'::jsonb)) s
    where s ->> 'id' = p_student_id and s ->> 'suspended' = 'true');
$$;

-- مزامنة عمود is_suspended مع البيانات. عند إعادة التفعيل تُلغى الجلسة القديمة.
create or replace function public.quran_sync_suspensions(p_data jsonb)
returns void language sql security definer set search_path = public, extensions as $$
  update public.quran_app_accounts a
     set is_suspended       = public.quran_student_suspended(p_data, a.student_id),
         session_token_hash = case when a.is_suspended then null else a.session_token_hash end,
         session_expires    = case when a.is_suspended then null else a.session_expires end
   where a.role = 'student'
     and a.is_suspended is distinct from public.quran_student_suspended(p_data, a.student_id);
$$;

-- ملخص الصدارة: يستثني المخفي والموقوف، ويرسل تقسيم الصفحة (sp) والمقطع المخصص (c)
create or replace function public.quran_leaderboard(p_data jsonb)
returns jsonb language sql stable security definer set search_path = public, extensions as $$
select coalesce(jsonb_agg(q.x order by q.ord), '[]'::jsonb) from (
  select e.ord,
    jsonb_build_object(
      'id',            e.s ->> 'id',
      'name',          e.s ->> 'name',
      'points',        coalesce(nullif(e.s ->> 'points', '')::numeric, 0)::int,
      'assistantDate', coalesce(e.s ->> 'assistantDate', ''),
      'streak',        coalesce(nullif(e.s ->> 'streak', '')::numeric, 0)::int,
      'badges',        case when jsonb_typeof(e.s -> 'badges') = 'array' then e.s -> 'badges' else '[]'::jsonb end,
      'autoBadges',    case when jsonb_typeof(e.s -> 'autoBadges') = 'array' then e.s -> 'autoBadges' else '[]'::jsonb end,
      'customBadges',  (select coalesce(jsonb_agg(jsonb_build_object('id', c ->> 'id', 'icon', c ->> 'icon', 'name', c ->> 'name', 'color', c ->> 'color')), '[]'::jsonb)
                        from jsonb_array_elements(case when jsonb_typeof(e.s -> 'customBadges') = 'array' then e.s -> 'customBadges' else '[]'::jsonb end) c),
      'pointsLog',     (select coalesce(jsonb_agg(jsonb_build_object('d', l ->> 'd', 'v', coalesce(nullif(l ->> 'v', '')::numeric, 0)::int)), '[]'::jsonb)
                        from jsonb_array_elements(case when jsonb_typeof(e.s -> 'pointsLog') = 'array' then e.s -> 'pointsLog' else '[]'::jsonb end) l),
      'total',         (select count(*) from jsonb_array_elements(coalesce(e.s -> 'plans', '[]'::jsonb)) pl,
                             jsonb_array_elements(coalesce(pl -> 'rows', '[]'::jsonb)) r),
      'rows',          (select coalesce(jsonb_agg(jsonb_build_object(
                          'd', coalesce(r ->> 'date', ''), 'g', r ->> 'grade',
                          'm', coalesce(nullif(r ->> 'memErr', '')::numeric, 0)::int,
                          't', coalesce(nullif(r ->> 'tajErr', '')::numeric, 0)::int,
                          'k', coalesce(r ->> 'type', ''),
                          'sp', coalesce(nullif(nullif(pl ->> 'split', '')::numeric, 0), 1)::int,
                          'c', coalesce(r ->> 'custom', '') = 'true')), '[]'::jsonb)
                        from jsonb_array_elements(coalesce(e.s -> 'plans', '[]'::jsonb)) pl,
                             jsonb_array_elements(coalesce(pl -> 'rows', '[]'::jsonb)) r
                        where coalesce(r ->> 'grade', '') <> '')
    ) as x
  from jsonb_array_elements(coalesce(p_data -> 'students', '[]'::jsonb)) with ordinality as e(s, ord)
  where coalesce(e.s ->> 'hidden', '') <> 'true'
    and coalesce(e.s ->> 'suspended', '') <> 'true'
) q;
$$;

create or replace function public.login_quran_account(p_username text, p_password text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  rec public.quran_app_accounts%rowtype; v_token text; v_data jsonb;
begin
  select * into rec from public.quran_app_accounts where username = p_username for update;
  if not found then return jsonb_build_object('ok', false, 'locked', false); end if;

  if rec.locked_until is not null and rec.locked_until > now() then
    return jsonb_build_object('ok', false, 'locked', true);
  end if;

  if rec.password = crypt(p_password, rec.password) then
    select data into v_data from public.quran_app_data where id = 'default_circle';
    -- رسالة الإيقاف لا تظهر إلا لمن أدخل كلمة المرور الصحيحة
    if rec.role = 'student' and (rec.is_suspended or public.quran_student_suspended(v_data, rec.student_id)) then
      return jsonb_build_object('ok', false, 'suspended', true);
    end if;
    v_token := encode(gen_random_bytes(32), 'hex');
    update public.quran_app_accounts
      set session_token_hash = encode(digest(v_token, 'sha256'), 'hex'),
          session_expires = now() + interval '30 days', failed_attempts = 0, locked_until = null
      where username = p_username;
    return jsonb_build_object('ok', true, 'token', v_token, 'role', rec.role, 'student_id', rec.student_id,
                              'data', public.quran_view_for(rec.role, rec.student_id, v_data));
  end if;

  update public.quran_app_accounts
    set failed_attempts = case when failed_attempts + 1 >= 5 then 0 else failed_attempts + 1 end,
        locked_until    = case when failed_attempts + 1 >= 5 then now() + interval '15 minutes' else null end
    where username = p_username;
  return jsonb_build_object('ok', false, 'locked', false);
end; $$;

create or replace function public.resume_quran_session(p_username text, p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare rec public.quran_app_accounts%rowtype; v_data jsonb;
begin
  select * into rec from public.quran_app_accounts
    where username = p_username
      and session_token_hash = encode(digest(p_token, 'sha256'), 'hex')
      and session_expires > now();
  if not found then return null; end if;
  select data into v_data from public.quran_app_data where id = 'default_circle';
  if rec.role = 'student' and (rec.is_suspended or public.quran_student_suspended(v_data, rec.student_id)) then
    update public.quran_app_accounts set session_token_hash = null, session_expires = null
      where username = p_username;
    return jsonb_build_object('suspended', true);
  end if;
  return jsonb_build_object('role', rec.role, 'student_id', rec.student_id,
                            'data', public.quran_view_for(rec.role, rec.student_id, v_data));
end; $$;

create or replace function public.save_quran_account(p_username text, p_token text, p_data jsonb)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_role text;
begin
  v_role := public.quran_session_role(p_username, p_token);
  if v_role is null then return 'invalid'; end if;
  if v_role <> 'teacher' then return 'forbidden'; end if;
  if p_data is null or jsonb_typeof(p_data -> 'students') is distinct from 'array' then return 'bad_input'; end if;

  insert into public.quran_app_data (id, data, updated_at) values ('default_circle', p_data, now())
  on conflict (id) do update set data = excluded.data, updated_at = now();
  perform public.quran_sync_suspensions(p_data);
  return 'ok';
end; $$;

-- إيقاف/تفعيل فوري من واجهة المعلم
create or replace function public.set_student_suspended(p_username text, p_token text, p_student_id text, p_suspended boolean)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_role text; v_data jsonb;
begin
  v_role := public.quran_session_role(p_username, p_token);
  if v_role is null then return jsonb_build_object('status', 'invalid'); end if;
  if v_role <> 'teacher' then return jsonb_build_object('status', 'forbidden'); end if;
  if p_student_id is null or p_suspended is null then return jsonb_build_object('status', 'bad_input'); end if;

  select data into v_data from public.quran_app_data where id = 'default_circle' for update;
  if not exists (select 1 from jsonb_array_elements(coalesce(v_data -> 'students', '[]'::jsonb)) s
                 where s ->> 'id' = p_student_id) then
    return jsonb_build_object('status', 'no_student');
  end if;

  v_data := jsonb_set(v_data, '{students}', (
    select jsonb_agg(case when e.s ->> 'id' = p_student_id
                          then jsonb_set(e.s, '{suspended}', to_jsonb(p_suspended)) else e.s end order by e.ord)
    from jsonb_array_elements(v_data -> 'students') with ordinality as e(s, ord)));
  update public.quran_app_data set data = v_data, updated_at = now() where id = 'default_circle';
  perform public.quran_sync_suspensions(v_data);
  return jsonb_build_object('status', 'ok');
end; $$;

create or replace function public.create_student_account(
  p_username text, p_token text, p_student_username text, p_student_password text, p_student_id text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_role text; v_data jsonb;
begin
  v_role := public.quran_session_role(p_username, p_token);
  if v_role is null then return jsonb_build_object('status', 'invalid'); end if;
  if v_role <> 'teacher' then return jsonb_build_object('status', 'forbidden'); end if;

  if p_student_username is null or p_student_username !~ '^[A-Za-z0-9_.@-]{3,50}$'
     or p_student_password is null or length(p_student_password) < 6 or length(p_student_password) > 100
     or p_student_id is null or length(p_student_id) = 0 then
    return jsonb_build_object('status', 'bad_input');
  end if;

  select data into v_data from public.quran_app_data where id = 'default_circle';
  if not exists (select 1 from jsonb_array_elements(coalesce(v_data -> 'students', '[]'::jsonb)) s
                 where s ->> 'id' = p_student_id) then
    return jsonb_build_object('status', 'no_student');
  end if;

  if exists (select 1 from public.quran_app_accounts
             where username = p_student_username and not (role = 'student' and student_id = p_student_id)) then
    return jsonb_build_object('status', 'exists');
  end if;

  delete from public.quran_app_accounts where role = 'student' and student_id = p_student_id;
  insert into public.quran_app_accounts (username, password, role, student_id, is_suspended)
  values (p_student_username, crypt(p_student_password, gen_salt('bf')), 'student', p_student_id,
          public.quran_student_suspended(v_data, p_student_id));
  return jsonb_build_object('status', 'ok');
end; $$;

-- الصلاحيات: service_role فقط
revoke execute on function public.quran_student_suspended(jsonb, text)                  from public, anon, authenticated;
revoke execute on function public.quran_sync_suspensions(jsonb)                         from public, anon, authenticated;
revoke execute on function public.quran_leaderboard(jsonb)                              from public, anon, authenticated;
revoke execute on function public.login_quran_account(text, text)                       from public, anon, authenticated;
revoke execute on function public.resume_quran_session(text, text)                      from public, anon, authenticated;
revoke execute on function public.save_quran_account(text, text, jsonb)                 from public, anon, authenticated;
revoke execute on function public.set_student_suspended(text, text, text, boolean)      from public, anon, authenticated;
revoke execute on function public.create_student_account(text, text, text, text, text)  from public, anon, authenticated;

grant execute on function public.login_quran_account(text, text)                        to service_role;
grant execute on function public.resume_quran_session(text, text)                       to service_role;
grant execute on function public.save_quran_account(text, text, jsonb)                  to service_role;
grant execute on function public.set_student_suspended(text, text, text, boolean)       to service_role;
grant execute on function public.create_student_account(text, text, text, text, text)   to service_role;

-- مزامنة أولية لجدول الحسابات فقط
select public.quran_sync_suspensions(data) from public.quran_app_data where id = 'default_circle';

commit;
