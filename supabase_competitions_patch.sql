-- صفحة المسابقات: يُنفَّذ بعد supabase_v6_patch.sql. آمن لإعادة التشغيل، ولا يعدّل أي بيانات.
-- إن أعدت تشغيل supabase.sql لاحقاً فأعد تشغيل هذا الملف بعده.
begin;

create or replace function public.quran_competitions_for_student(p_student_id text, p_data jsonb)
returns jsonb language sql stable security definer set search_path = public, extensions as $$
with comps as (
  select c.value as c, c.ordinality as o
  from jsonb_array_elements(coalesce(p_data -> 'competitions', '[]'::jsonb)) with ordinality c
  where c.value ->> 'visible' = 'true'
)
select coalesce(jsonb_agg(
  jsonb_build_object('id', c -> 'id', 'title', c -> 'title', 'subtitle', c -> 'subtitle', 'visible', true,
    'startDate', c -> 'startDate', 'endDate', c -> 'endDate', 'prizes', c -> 'prizes',
    'myEntry', (select e from jsonb_array_elements(coalesce(c -> 'entries', '[]'::jsonb)) e
                where e ->> 'studentId' = p_student_id limit 1),
    'standings', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'studentId', e ->> 'studentId',
        'name', coalesce(s.v ->> 'name', e ->> 'name'),
        'circle', coalesce(s.v ->> 'circle', e ->> 'circle', ''),
        'juzs', e -> 'juzs',
        'done', m.done, 'total', m.total, 'pct', coalesce(round(m.done * 100.0 / nullif(m.total, 0)), 0),
        'fullPages', m.full_pages, 'totalPages', m.total_pages, 'excellent', m.excellent,
        'memErr', m.mem, 'tajErr', m.taj, 'points', m.points)), '[]'::jsonb)
      from jsonb_array_elements(coalesce(c -> 'entries', '[]'::jsonb)) e
      left join lateral (
        select x as v from jsonb_array_elements(coalesce(p_data -> 'students', '[]'::jsonb)) x
        where x ->> 'id' = e ->> 'studentId' limit 1) s on true
      cross join lateral (
        select coalesce(sum(done), 0) done, coalesce(sum(total), 0) total,
               coalesce(sum(full_pages), 0) full_pages, coalesce(sum(total_pages), 0) total_pages,
               coalesce(sum(excellent), 0) excellent, coalesce(sum(mem), 0) mem, coalesce(sum(taj), 0) taj,
               round(coalesce(sum(greatest(0, round(pts, 1))), 0), 1) points
        from (
          select count(*) total,
                 count(*) filter (where g <> '') done,
                 count(*) filter (where is_full) total_pages,
                 count(*) filter (where is_full and ok) full_pages,
                 count(*) filter (where is_full and g = 'ممتاز') excellent,
                 sum(mem) mem, sum(taj) taj,
                 sum(case when not ok then 0
                          when is_full then case when g = 'ممتاز' then 5 else 3 end
                          when k like 'h%' then case when split = 1 then 5 else 2.0 / split end
                          else 3.0 / split end - (mem + taj) * 0.5) pts
          from (
            select pl.n, coalesce(nullif(pl.v ->> 'split', '')::int, 2) split,
                   coalesce(r ->> 'grade', '') g,
                   coalesce(r ->> 'grade', '') not in ('', 'إعادة') ok,
                   coalesce(r ->> 'isFullPage', '') = 'true' is_full,
                   coalesce(r ->> 'stageKey', '') k,
                   coalesce(nullif(r ->> 'memErr', '')::int, 0) mem,
                   coalesce(nullif(r ->> 'tajErr', '')::int, 0) taj
            from jsonb_array_elements(coalesce(e -> 'plans', '[]'::jsonb)) with ordinality pl(v, n),
                 jsonb_array_elements(coalesce(pl.v -> 'rows', '[]'::jsonb)) r
          ) rows_ group by n
        ) plans_
      ) m
      where coalesce(s.v ->> 'suspended', '') <> 'true' and coalesce(s.v ->> 'hidden', '') <> 'true'
    )
  ) order by o), '[]'::jsonb)
from comps;
$$;

-- نُبقي quran_view_for السابقة كما هي (باسم _base) ونغلّفها
do $do$
declare f regprocedure := to_regprocedure('public.quran_view_for(text,text,jsonb)');
begin
  if f is null then raise exception 'quran_view_for(text,text,jsonb) غير موجودة: نفّذ الملفات السابقة أولاً'; end if;
  if (select prosrc from pg_proc where oid = f) not like '%quran_view_for_base%' then
    drop function if exists public.quran_view_for_base(text, text, jsonb);
    alter function public.quran_view_for(text, text, jsonb) rename to quran_view_for_base;
  end if;
end $do$;

create or replace function public.quran_view_for(p_role text, p_student_id text, p_data jsonb)
returns jsonb language sql stable security definer set search_path = public, extensions as $$
  select case when p_role = 'student'
    then public.quran_view_for_base(p_role, p_student_id, p_data)
         || jsonb_build_object('competitions', public.quran_competitions_for_student(p_student_id, p_data))
    else public.quran_view_for_base(p_role, p_student_id, p_data) end;
$$;

revoke execute on function public.quran_competitions_for_student(text, jsonb) from public, anon, authenticated;
revoke execute on function public.quran_view_for(text, text, jsonb)           from public, anon, authenticated;
revoke execute on function public.quran_view_for_base(text, text, jsonb)      from public, anon, authenticated;
grant execute on function public.quran_competitions_for_student(text, jsonb)  to service_role;
grant execute on function public.quran_view_for(text, text, jsonb)            to service_role;

commit;
