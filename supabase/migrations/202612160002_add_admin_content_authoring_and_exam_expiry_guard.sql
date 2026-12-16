-- Admin-authorized content authoring and expiry-safe certificate issuance.
create or replace function public.finish_certification_exam(p_attempt_id uuid)
returns table(
  final_score integer,
  total integer,
  final_percentage numeric,
  did_pass boolean,
  certificate_number text,
  final_status text
)
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_user_id uuid := auth.uid();
  v_attempt public.certification_exam_attempts%rowtype;
  v_exam public.certification_exams%rowtype;
  v_score integer;
  v_total integer;
  v_percent numeric(5,2);
  v_passed boolean;
  v_status text;
  v_name text;
  v_certificate_no text;
begin
  if v_user_id is null then
    raise exception 'กรุณาเข้าสู่ระบบก่อนส่งข้อสอบ';
  end if;

  select * into v_attempt
  from public.certification_exam_attempts
  where id = p_attempt_id and user_id = v_user_id
  for update;

  if not found then raise exception 'ไม่พบรายการสอบ'; end if;

  if v_attempt.status <> 'in_progress' then
    select c.certificate_no into v_certificate_no
    from public.certificates c where c.attempt_id = p_attempt_id;
    return query select v_attempt.score, v_attempt.total_questions,
      v_attempt.percentage, v_attempt.passed, v_certificate_no, v_attempt.status;
    return;
  end if;

  select * into v_exam from public.certification_exams where id = v_attempt.exam_id;

  select count(*)::integer into v_total
  from public.certification_exam_attempt_questions where attempt_id = p_attempt_id;

  select count(*)::integer into v_score
  from public.certification_exam_answers aa
  join private.question_answer_keys k
    on k.question_id = aa.question_id
   and k.correct_option_id = aa.selected_option_id
  where aa.attempt_id = p_attempt_id;

  v_percent := case when v_total > 0
    then round((v_score::numeric / v_total::numeric) * 100, 2) else 0 end;
  v_status := case when now() > v_attempt.expires_at then 'expired' else 'completed' end;
  v_passed := (v_status = 'completed' and v_percent >= v_exam.passing_score);

  update public.certification_exam_attempts
  set score = v_score, total_questions = v_total, percentage = v_percent,
      passed = v_passed, status = v_status, completed_at = now()
  where id = p_attempt_id;

  if v_passed then
    select coalesce(nullif(p.full_name,''), nullif(p.display_name,''), 'ผู้เข้าสอบ')
    into v_name from public.profiles p where p.id = v_user_id;
    v_name := coalesce(v_name, 'ผู้เข้าสอบ');

    insert into public.certificates (
      attempt_id, user_id, recipient_name, exam_title, issuer_name,
      score, total_questions, percentage
    ) values (
      p_attempt_id, v_user_id, v_name, v_exam.title, v_exam.issuer_name,
      v_score, v_total, v_percent
    ) on conflict (attempt_id) do nothing;

    select c.certificate_no into v_certificate_no
    from public.certificates c where c.attempt_id = p_attempt_id;
  end if;

  return query select v_score, v_total, v_percent, v_passed, v_certificate_no, v_status;
end;
$$;

create or replace function public.admin_create_certification_exam(
  p_subject_id uuid,
  p_title text,
  p_description text,
  p_duration_minutes integer,
  p_question_count integer,
  p_passing_score numeric,
  p_difficulty text default null,
  p_issuer_name text default 'TCAS SMART PREP'
)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare v_id uuid;
begin
  if coalesce(auth.jwt()->'app_metadata'->>'role','') <> 'admin' then
    raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ';
  end if;
  if length(trim(coalesce(p_title,''))) < 3 then raise exception 'กรุณาระบุชื่อการสอบ'; end if;
  insert into public.certification_exams(
    subject_id,title,description,duration_minutes,question_count,
    passing_score,difficulty,issuer_name,status
  ) values (
    p_subject_id,trim(p_title),p_description,p_duration_minutes,p_question_count,
    p_passing_score,p_difficulty,coalesce(nullif(trim(p_issuer_name),''),'TCAS SMART PREP'),'draft'
  ) returning id into v_id;
  return v_id;
end;
$$;

create or replace function public.admin_create_question(
  p_subject_id uuid,
  p_question_text text,
  p_topic text,
  p_difficulty text,
  p_options jsonb,
  p_correct_option_order integer,
  p_explanation text
)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_question_id uuid;
  v_correct_option_id uuid;
  v_option_count integer;
begin
  if coalesce(auth.jwt()->'app_metadata'->>'role','') <> 'admin' then
    raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ';
  end if;
  if length(trim(coalesce(p_question_text,''))) < 5 then raise exception 'เนื้อหาข้อสอบสั้นเกินไป'; end if;
  if jsonb_typeof(p_options) <> 'array' then raise exception 'ตัวเลือกต้องเป็นรายการ'; end if;
  select count(*) into v_option_count from jsonb_array_elements_text(p_options);
  if v_option_count < 2 or v_option_count > 8 then raise exception 'ต้องมีตัวเลือก 2 ถึง 8 ข้อ'; end if;
  if p_correct_option_order < 1 or p_correct_option_order > v_option_count then raise exception 'ลำดับเฉลยไม่ถูกต้อง'; end if;

  insert into public.questions(subject_id,question_text,topic,difficulty,status)
  values (p_subject_id,trim(p_question_text),p_topic,p_difficulty,'published')
  returning id into v_question_id;

  with inserted as (
    insert into public.question_options(question_id,option_text,option_order)
    select v_question_id, value, ordinality::integer
    from jsonb_array_elements_text(p_options) with ordinality
    returning id, option_order
  )
  select id into v_correct_option_id from inserted
  where option_order = p_correct_option_order;

  insert into private.question_answer_keys(question_id,correct_option_id,explanation)
  values(v_question_id,v_correct_option_id,p_explanation);

  return v_question_id;
end;
$$;

create or replace function public.admin_publish_certification_exam(p_exam_id uuid)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare v_exam public.certification_exams%rowtype; v_count integer;
begin
  if coalesce(auth.jwt()->'app_metadata'->>'role','') <> 'admin' then
    raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ';
  end if;
  select * into v_exam from public.certification_exams where id=p_exam_id for update;
  if not found then raise exception 'ไม่พบรายการสอบ'; end if;

  select count(*)::integer into v_count
  from public.questions q
  join public.question_options o on o.question_id=q.id
  join private.question_answer_keys k on k.question_id=q.id
  where q.subject_id=v_exam.subject_id
    and q.status='published'
    and (v_exam.difficulty is null or q.difficulty=v_exam.difficulty)
  group by q.id
  having count(o.id)>=2;

  -- Recount eligible question IDs as a separate scalar.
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

  update public.certification_exams set status='published',updated_at=now()
  where id=p_exam_id;
end;
$$;

revoke all on function public.admin_create_certification_exam(uuid,text,text,integer,integer,numeric,text,text) from public,anon;
revoke all on function public.admin_create_question(uuid,text,text,text,jsonb,integer,text) from public,anon;
revoke all on function public.admin_publish_certification_exam(uuid) from public,anon;
grant execute on function public.admin_create_certification_exam(uuid,text,text,integer,integer,numeric,text,text) to authenticated;
grant execute on function public.admin_create_question(uuid,text,text,text,jsonb,integer,text) to authenticated;
grant execute on function public.admin_publish_certification_exam(uuid) to authenticated;
