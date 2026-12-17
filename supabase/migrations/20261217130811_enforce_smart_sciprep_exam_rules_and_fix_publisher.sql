create or replace function public.admin_create_certification_exam(
  p_subject_id uuid,
  p_title text,
  p_description text,
  p_duration_minutes integer,
  p_question_count integer,
  p_passing_score numeric,
  p_difficulty text default null,
  p_issuer_name text default 'Smart SciPrep'
)
returns uuid
language plpgsql
security definer
set search_path to 'pg_catalog', 'public'
as $function$
declare
  v_id uuid;
begin
  if coalesce(auth.jwt()->'app_metadata'->>'role','') <> 'admin' then
    raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ';
  end if;
  if length(trim(coalesce(p_title,''))) < 3 then
    raise exception 'กรุณาระบุชื่อการสอบ';
  end if;
  if p_duration_minutes <> 90 then
    raise exception 'เวลาสอบต้องเป็น 90 นาที';
  end if;
  if p_question_count <> 30 then
    raise exception 'จำนวนข้อสอบต้องเป็น 30 ข้อ';
  end if;
  if p_passing_score <> 70 then
    raise exception 'เกณฑ์ผ่านต้องเป็น 70 เปอร์เซ็นต์';
  end if;
  insert into public.certification_exams(
    subject_id,title,description,duration_minutes,question_count,
    passing_score,difficulty,issuer_name,status
  ) values (
    p_subject_id,trim(p_title),p_description,90,30,
    70,p_difficulty,'Smart SciPrep','draft'
  ) returning id into v_id;
  return v_id;
end;
$function$;

create or replace function public.admin_publish_certification_exam(p_exam_id uuid)
returns void
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'private'
as $function$
declare
  v_exam public.certification_exams%rowtype;
  v_count integer;
begin
  if coalesce(auth.jwt()->'app_metadata'->>'role','') <> 'admin' then
    raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ';
  end if;
  select * into v_exam
  from public.certification_exams
  where id=p_exam_id
  for update;
  if not found then raise exception 'ไม่พบรายการสอบ'; end if;

  select count(*)::integer into v_count
  from (
    select q.id
    from public.questions q
    join public.question_options o on o.question_id=q.id
    join private.question_answer_keys k on k.question_id=q.id
    where q.subject_id=v_exam.subject_id
      and q.status='published'
      and (v_exam.difficulty is null or q.difficulty=v_exam.difficulty)
    group by q.id
    having count(o.id)>=2
  ) eligible;

  if coalesce(v_count,0) < v_exam.question_count then
    raise exception 'จำนวนข้อสอบที่มีตัวเลือกและเฉลยยังไม่เพียงพอ';
  end if;

  update public.certification_exams
  set status='published',updated_at=now()
  where id=p_exam_id;
end;
$function$;
