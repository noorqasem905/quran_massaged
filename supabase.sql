	-- ============================================================
	-- سجل متابعة القرآن — Supabase SQL (v4: أدوار + حسابات الطلاب)
	-- سكربت تراكمي وآمن لإعادة التشغيل. لا يحذف ولا يعدّل أي شيء في quran_app_data.
	-- يتطلب أن تكون جداول v3 موجودة (quran_app_accounts / quran_app_data).
	-- ============================================================

	create extension if not exists pgcrypto with schema extensions;

	-- (للتثبيت الجديد فقط — لا تأثير إن كانت الجداول موجودة)
	create table if not exists public.quran_app_accounts (
	username text primary key, password text not null,
	session_token_hash text, session_expires timestamptz,
	failed_attempts int not null default 0, locked_until timestamptz,
	updated_at timestamptz not null default now()
	);
	create table if not exists public.quran_app_data (
	id text primary key, data jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now()
	);
	insert into public.quran_app_data (id, data) values ('default_circle', '{}'::jsonb) on conflict (id) do nothing;

	-- 1) الأدوار وربط الطالب
	alter table public.quran_app_accounts
	add column if not exists role       text not null default 'teacher',
	add column if not exists student_id text;

	do $$
	begin
	if not exists (select 1 from pg_constraint where conname = 'quran_accounts_role_chk') then
		alter table public.quran_app_accounts
		add constraint quran_accounts_role_chk check (role in ('teacher', 'student'));
	end if;
	if not exists (select 1 from pg_constraint where conname = 'quran_accounts_student_chk') then
		alter table public.quran_app_accounts
		add constraint quran_accounts_student_chk check (role = 'teacher' or student_id is not null);
	end if;
	end $$;

	-- حساب واحد لكل طالب
	create unique index if not exists quran_accounts_student_uidx
	on public.quran_app_accounts (student_id) where role = 'student';

	alter table public.quran_app_accounts enable row level security;
	alter table public.quran_app_data     enable row level security;
	revoke all on public.quran_app_accounts from anon, authenticated;
	revoke all on public.quran_app_data     from anon, authenticated;

	-- 2) دوال مساعدة داخلية
	drop function if exists public.quran_session_role(text, text);
	create function public.quran_session_role(p_username text, p_token text)
	returns text language sql stable security definer set search_path = public, extensions as $$
	select role from public.quran_app_accounts
	where username = p_username
		and session_token_hash = encode(digest(p_token, 'sha256'), 'hex')
		and session_expires > now();
	$$;

	-- ملخص الصدارة لكل الطلاب (أرقام فقط، بلا تفاصيل التسميع)
	create or replace function public.quran_leaderboard(p_data jsonb)
	returns jsonb language sql stable security definer set search_path = public, extensions as $$
	select coalesce(jsonb_agg(q.x), '[]'::jsonb) from (
		select jsonb_build_object(
		'id',            s ->> 'id',
		'name',          s ->> 'name',
		'points',        coalesce(nullif(s ->> 'points', '')::int, 0),
		'assistantDate', coalesce(s ->> 'assistantDate', ''),
		'total',         count(r),
		'done',          count(r) filter (where coalesce(r ->> 'grade', '') <> ''),
		'excellent',     count(r) filter (where r ->> 'grade' = 'ممتاز'),
		'memErr',        coalesce(sum(nullif(r ->> 'memErr', '')::int), 0),
		'tajErr',        coalesce(sum(nullif(r ->> 'tajErr', '')::int), 0)
		) as x
		from jsonb_array_elements(coalesce(p_data -> 'students', '[]'::jsonb)) s
		left join lateral jsonb_array_elements(coalesce(s -> 'plans', '[]'::jsonb)) pl on true
		left join lateral jsonb_array_elements(coalesce(pl -> 'rows', '[]'::jsonb)) r on true
		group by s
	) q;
	$$;

	-- ما يراه كل دور: المعلم كل شيء، الطالب سجله فقط + ملخص الصدارة
	create or replace function public.quran_view_for(p_role text, p_student_id text, p_data jsonb)
	returns jsonb language sql stable security definer set search_path = public, extensions as $$
	select case when p_role = 'student' then
		jsonb_build_object(
		'settings',    coalesce(p_data -> 'settings', '{}'::jsonb),
		'students',    coalesce((select jsonb_agg(s) from jsonb_array_elements(coalesce(p_data -> 'students', '[]'::jsonb)) s
									where s ->> 'id' = p_student_id), '[]'::jsonb),
		'leaderboard', public.quran_leaderboard(p_data))
	else coalesce(p_data, '{}'::jsonb) end;
	$$;

	-- 3) الدوال الرئيسية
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
		v_token := encode(gen_random_bytes(32), 'hex');
		update public.quran_app_accounts
		set session_token_hash = encode(digest(v_token, 'sha256'), 'hex'),
			session_expires = now() + interval '30 days', failed_attempts = 0, locked_until = null
		where username = p_username;
		select data into v_data from public.quran_app_data where id = 'default_circle';
		return jsonb_build_object('ok', true, 'token', v_token, 'role', rec.role, 'student_id', rec.student_id,
								'data', public.quran_view_for(rec.role, rec.student_id, v_data));
	end if;

	update public.quran_app_accounts
		set failed_attempts = case when failed_attempts + 1 >= 5 then 0 else failed_attempts + 1 end,
			locked_until    = case when failed_attempts + 1 >= 5 then now() + interval '15 minutes' else null end
	where username = p_username;
	return jsonb_build_object('ok', false, 'locked', false);
	end; $$;

	-- يعيد {role, student_id, data} أو null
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
	return jsonb_build_object('role', rec.role, 'student_id', rec.student_id,
								'data', public.quran_view_for(rec.role, rec.student_id, v_data));
	end; $$;

	-- الحفظ: للمعلم فقط. يعيد 'ok' | 'invalid' | 'forbidden' | 'bad_input'
	drop function if exists public.save_quran_account(text, text, jsonb);
	create function public.save_quran_account(p_username text, p_token text, p_data jsonb)
	returns text language plpgsql security definer set search_path = public, extensions as $$
	declare v_role text;
	begin
	v_role := public.quran_session_role(p_username, p_token);
	if v_role is null then return 'invalid'; end if;
	if v_role <> 'teacher' then return 'forbidden'; end if;
	if p_data is null or jsonb_typeof(p_data -> 'students') is distinct from 'array' then return 'bad_input'; end if;

	insert into public.quran_app_data (id, data, updated_at) values ('default_circle', p_data, now())
	on conflict (id) do update set data = excluded.data, updated_at = now();
	return 'ok';
	end; $$;

	create or replace function public.logout_quran_account(p_username text, p_token text)
	returns void language plpgsql security definer set search_path = public, extensions as $$
	begin
	update public.quran_app_accounts set session_token_hash = null, session_expires = null
	where username = p_username and session_token_hash = encode(digest(p_token, 'sha256'), 'hex');
	end; $$;

	-- إنشاء/تغيير كلمة سر حساب (من SQL Editor). المعلمون الجدد: يبقى الدور teacher افتراضياً
	create or replace function public.upsert_quran_account(p_username text, p_password text)
	returns void language plpgsql security definer set search_path = public, extensions as $$
	begin
	insert into public.quran_app_accounts (username, password)
	values (p_username, crypt(p_password, gen_salt('bf')))
	on conflict (username) do update
		set password = crypt(p_password, gen_salt('bf')),
			session_token_hash = null, session_expires = null, failed_attempts = 0, locked_until = null;
	end; $$;

	-- 4) إدارة حسابات الطلاب (المعلم فقط) — تعيد jsonb {status, ...}
	drop function if exists public.list_student_accounts(text, text);
	create function public.list_student_accounts(p_username text, p_token text)
	returns jsonb language plpgsql security definer set search_path = public, extensions as $$
	declare v_role text;
	begin
	v_role := public.quran_session_role(p_username, p_token);
	if v_role is null then return jsonb_build_object('status', 'invalid'); end if;
	if v_role <> 'teacher' then return jsonb_build_object('status', 'forbidden'); end if;
	return jsonb_build_object('status', 'ok', 'accounts', coalesce(
		(select jsonb_agg(jsonb_build_object('username', username, 'student_id', student_id))
		from public.quran_app_accounts where role = 'student'), '[]'::jsonb));
	end; $$;

	drop function if exists public.create_student_account(text, text, text, text, text);
	create function public.create_student_account(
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
	insert into public.quran_app_accounts (username, password, role, student_id)
	values (p_student_username, crypt(p_student_password, gen_salt('bf')), 'student', p_student_id);
	return jsonb_build_object('status', 'ok');
	end; $$;

	drop function if exists public.delete_student_account(text, text, text);
	create function public.delete_student_account(p_username text, p_token text, p_student_id text)
	returns jsonb language plpgsql security definer set search_path = public, extensions as $$
	declare v_role text;
	begin
	v_role := public.quran_session_role(p_username, p_token);
	if v_role is null then return jsonb_build_object('status', 'invalid'); end if;
	if v_role <> 'teacher' then return jsonb_build_object('status', 'forbidden'); end if;
	delete from public.quran_app_accounts where role = 'student' and student_id = p_student_id;
	return jsonb_build_object('status', 'ok');
	end; $$;

	-- 5) الصلاحيات: service_role فقط
	revoke execute on function public.quran_session_role(text, text)                       from public, anon, authenticated;
	revoke execute on function public.quran_leaderboard(jsonb)                              from public, anon, authenticated;
	revoke execute on function public.quran_view_for(text, text, jsonb)                     from public, anon, authenticated;
	revoke execute on function public.login_quran_account(text, text)                       from public, anon, authenticated;
	revoke execute on function public.resume_quran_session(text, text)                      from public, anon, authenticated;
	revoke execute on function public.save_quran_account(text, text, jsonb)                 from public, anon, authenticated;
	revoke execute on function public.logout_quran_account(text, text)                      from public, anon, authenticated;
	revoke execute on function public.upsert_quran_account(text, text)                      from public, anon, authenticated;
	revoke execute on function public.list_student_accounts(text, text)                     from public, anon, authenticated;
	revoke execute on function public.create_student_account(text, text, text, text, text)  from public, anon, authenticated;
	revoke execute on function public.delete_student_account(text, text, text)              from public, anon, authenticated;

	grant execute on function public.login_quran_account(text, text)                        to service_role;
	grant execute on function public.resume_quran_session(text, text)                       to service_role;
	grant execute on function public.save_quran_account(text, text, jsonb)                  to service_role;
	grant execute on function public.logout_quran_account(text, text)                       to service_role;
	grant execute on function public.list_student_accounts(text, text)                      to service_role;
	grant execute on function public.create_student_account(text, text, text, text, text)   to service_role;
	grant execute on function public.delete_student_account(text, text, text)               to service_role;

	-- تحقق سريع (يجب أن يبقى عدد الطلاب كما هو):
	-- select jsonb_array_length(data -> 'students') from public.quran_app_data where id = 'default_circle';
	-- تأكد أن حسابك الحالي معلم:
	-- select username, role from public.quran_app_accounts;
