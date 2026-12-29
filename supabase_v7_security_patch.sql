-- v7: منع الكتابة فوق تعديلات أحدث. آمن لإعادة التشغيل ولا يغيّر محتوى data.
-- الترتيب: supabase.sql ← v6 ← competitions ← v7 (لا حاجة إلى v5)
begin;
alter table public.quran_app_data add column if not exists version bigint not null default 1;

create or replace function public.quran_bump_version() returns trigger language plpgsql as $$
begin new.version := old.version + 1; return new; end $$;
drop trigger if exists quran_data_version on public.quran_app_data;
create trigger quran_data_version before update on public.quran_app_data
  for each row execute function public.quran_bump_version();

create or replace function public.save_quran_account_v(p_username text, p_token text, p_data jsonb, p_expected bigint)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_ver bigint; v_st text;
begin
  if public.quran_session_role(p_username, p_token) is distinct from 'teacher' then
    return jsonb_build_object('status', public.save_quran_account(p_username, p_token, p_data));
  end if;
  select version into v_ver from public.quran_app_data where id = 'default_circle' for update;
  if v_ver is distinct from p_expected then return jsonb_build_object('status', 'conflict'); end if;
  v_st := public.save_quran_account(p_username, p_token, p_data);
  select version into v_ver from public.quran_app_data where id = 'default_circle';
  return jsonb_build_object('status', v_st, 'version', v_ver);
end $$;
revoke execute on function public.save_quran_account_v(text,text,jsonb,bigint) from public, anon, authenticated;
grant execute on function public.save_quran_account_v(text,text,jsonb,bigint) to service_role;
-- لوحة الصدارة: مجاميع جاهزة فقط، بلا سجلات خام. التوقيت المحلي: Asia/Amman
create or replace function public.safe_numeric(t text) returns numeric language sql immutable as $$
  select case when t ~ '^\s*-?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d{1,2})?\s*$' then t::numeric else 0 end $$;
create or replace function public.safe_array(j jsonb) returns jsonb language sql immutable as $$
  select case when jsonb_typeof(j) = 'array' then j else '[]'::jsonb end $$;

create or replace function public.quran_leaderboard(p_data jsonb)
returns jsonb language sql stable security definer set search_path = public, extensions as $$
with t as (select (now() at time zone 'Asia/Amman')::date d),
periods(k, start) as (
  select 'all', '' from t
  union all select 'day', to_char(d, 'YYYY-MM-DD') from t
  union all select 'week', to_char(d - ((extract(dow from d)::int + 1) % 7), 'YYYY-MM-DD') from t
  union all select 'month', to_char(d, 'YYYY-MM') || '-01' from t),
st as (
  select s, o from jsonb_array_elements(public.safe_array(p_data -> 'students')) with ordinality e(s, o)
  where coalesce(s ->> 'hidden', '') <> 'true' and coalesce(s ->> 'suspended', '') <> 'true')
select coalesce(jsonb_agg(jsonb_build_object(
  'id', s -> 'id', 'name', s -> 'name',
  'assistantDate', coalesce(s ->> 'assistantDate', ''),
  'streak', greatest(0, trunc(public.safe_numeric(s ->> 'streak'))),
  'badges', public.safe_array(s -> 'badges'),
  'autoBadges', public.safe_array(s -> 'autoBadges'),
  'customBadges', (select coalesce(jsonb_agg(jsonb_build_object('id', c -> 'id', 'icon', c -> 'icon', 'name', c -> 'name', 'color', c -> 'color')), '[]'::jsonb)
                   from jsonb_array_elements(public.safe_array(s -> 'customBadges')) c),
  'total', (select count(*) from jsonb_array_elements(public.safe_array(s -> 'plans')) pl,
                 jsonb_array_elements(public.safe_array(pl -> 'rows')) r),
  'doneCount', (select count(*) from jsonb_array_elements(public.safe_array(s -> 'plans')) pl,
                 jsonb_array_elements(public.safe_array(pl -> 'rows')) r where coalesce(r ->> 'grade', '') <> ''),
  'periods', (
    select jsonb_object_agg(p.k, jsonb_build_object(
      'pts', case when p.k = 'all' then public.safe_numeric(s ->> 'points') else
        (select coalesce(sum(public.safe_numeric(l ->> 'v')), 0) from jsonb_array_elements(public.safe_array(s -> 'pointsLog')) l
         where coalesce(l ->> 'd', '') collate "C" >= p.start) end,
      'hifz', a.hifz, 'review', a.review, 'excellent', a.excellent, 'errors', a.errors))
    from periods p cross join lateral (
      select round(coalesce(sum(f) filter (where position('مراجعة' in k) = 0), 0), 4) hifz,
             round(coalesce(sum(f) filter (where position('مراجعة' in k) > 0), 0), 4) review,
             round(coalesce(sum(f) filter (where g = 'ممتاز'), 0), 4) excellent,
             coalesce(sum(err), 0) errors
      from (
        select r ->> 'grade' g, coalesce(r ->> 'type', '') k,
               case when r ->> 'custom' = 'true' then 0.5
                    else 1.0 / coalesce(nullif(public.safe_numeric(pl ->> 'split'), 0), 1) end f,
               public.safe_numeric(r ->> 'memErr') + public.safe_numeric(r ->> 'tajErr') err
        from jsonb_array_elements(public.safe_array(s -> 'plans')) pl,
             jsonb_array_elements(public.safe_array(pl -> 'rows')) r
        where coalesce(r ->> 'grade', '') <> '' and coalesce(r ->> 'date', '') collate "C" >= p.start
      ) rr) a)
  ) order by o), '[]'::jsonb)
from st;
$$;
revoke execute on function public.safe_numeric(text), public.safe_array(jsonb), public.quran_leaderboard(jsonb) from public, anon, authenticated;
commit;
