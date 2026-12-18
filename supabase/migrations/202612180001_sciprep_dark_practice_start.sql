create or replace function public.sciprep_start_attempt(p_subject_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, private, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_subject_id uuid;
  v_db_subject_code text;
  v_session_no integer;
  v_attempt_id uuid;
  v_ids uuid[];
  v_reused integer := 0;
begin
  if v_uid is null then raise exception 'กรุณาเข้าสู่ระบบก่อนเริ่มฝึก'; end if;
  if p_subject_code not in ('phy','chem','bio') then raise exception 'รหัสวิชาไม่ถูกต้อง'; end if;
  v_db_subject_code := case p_subject_code when 'phy' then 'physics' when 'chem' then 'chemistry' when 'bio' then 'biology' end;
  select id into v_subject_id from public.subjects where code = v_db_subject_code;
  if v_subject_id is null then raise exception 'ไม่พบรายวิชานี้'; end if;
  select count(*) + 1 into v_session_no from public.attempts where user_id = v_uid and subject_id = v_subject_id;
  with candidates as (
    select q.id, (w.question_key is not null) as is_wrong, u.last_session,
      (u.last_session is not null and u.last_session > v_session_no - 5) as recently_used,
      row_number() over (order by (w.question_key is not null) desc,
        case when u.last_session is null or u.last_session <= v_session_no - 5 then 0 else 1 end,
        u.last_session asc nulls first, random()) as rn
    from public.questions q
    left join public.question_usage u on u.user_id=v_uid and u.question_key=q.id::text
    left join public.wrong_questions w on w.user_id=v_uid and w.question_key=q.id::text
    where q.subject_id=v_subject_id and q.status='published'
  )
  select array_agg(id order by rn), count(*) filter(where recently_used)
  into v_ids,v_reused from candidates where rn<=30;
  if coalesce(cardinality(v_ids),0)<30 then
    raise exception 'คลังข้อสอบวิชานี้มีเพียง % ข้อที่เผยแพร่ ต้องมีอย่างน้อย 30 ข้อ', coalesce(cardinality(v_ids),0);
  end if;
  v_attempt_id:=public.create_attempt(v_subject_id,v_ids);
  insert into public.question_usage(user_id,question_key,subject,last_session)
  select v_uid,unnest(v_ids)::text,p_subject_code,v_session_no
  on conflict(user_id,question_key) do update
  set subject=excluded.subject,last_session=excluded.last_session;
  return jsonb_build_object('attempt_id',v_attempt_id,'question_ids',to_jsonb(v_ids),
    'total',cardinality(v_ids),'session_no',v_session_no,
    'reused_old_questions',v_reused>0,'reused_count',v_reused);
end;
$$;
revoke all on function public.sciprep_start_attempt(text) from public,anon;
grant execute on function public.sciprep_start_attempt(text) to authenticated;