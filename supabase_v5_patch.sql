-- ============================================================
-- v5: ملخص الصدارة الموسّع (الحماس + الشارات + سجل النقاط + صفوف مختصرة للفترات)
-- آمن لإعادة التشغيل. لا يمس quran_app_data ولا الصلاحيات الحالية.
-- الطالب يرى فقط: الاسم، الأرقام، التواريخ، التقييم، عدد الأخطاء (بدون ملاحظات التسميع أو أسماء السور أو أسباب النقاط).
-- ============================================================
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
                          'k', coalesce(r ->> 'type', ''))), '[]'::jsonb)
                        from jsonb_array_elements(coalesce(e.s -> 'plans', '[]'::jsonb)) pl,
                             jsonb_array_elements(coalesce(pl -> 'rows', '[]'::jsonb)) r
                        where coalesce(r ->> 'grade', '') <> '')
    ) as x
  from jsonb_array_elements(coalesce(p_data -> 'students', '[]'::jsonb)) with ordinality as e(s, ord)
) q;
$$;
-- تحقق: select public.quran_leaderboard(data) from public.quran_app_data where id = 'default_circle';
