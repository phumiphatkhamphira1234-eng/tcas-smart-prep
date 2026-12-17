-- A previously certified subject may be retaken without another certificate.
-- The retake result is returned as "retake" so the client displays score only.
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
as $function$
declare
  v_user_id uuid := auth.uid();
  v_attempt public.certification_exam_attempts%rowtype;
  v_exam public.certification_exams%rowtype;
  v_score integer;
  v_total integer;
  v_percent numeric(5,2);
  v_passed boolean;
  v_status text;
  v_final_status text;
  v_name text;
  v_certificate_no text;
  v_previously_certified boolean := false;
begin
  if v_user_id is null then
    raise exception 'กรุณาเข้าสู่ระบบก่อนส่งข้อสอบ';
  end if;

  select * into v_attempt
  from public.certification_exam_attempts
  where id = p_attempt_id and user_id = v_user_id
  for update;

  if not found then
    raise exception 'ไม่พบรายการสอบ';
  end if;

  select * into v_exam
  from public.certification_exams
  where id = v_attempt.exam_id;

  if not found then
    raise exception 'ไม่พบข้อมูลการสอบ';
  end if;

  select exists (
    select 1
    from public.certificates c
    join public.certification_exam_attempts previous_attempt
      on previous_attempt.id = c.attempt_id
    join public.certification_exams previous_exam
      on previous_exam.id = previous_attempt.exam_id
    where c.user_id = v_user_id
      and previous_exam.subject_id = v_exam.subject_id
      and previous_attempt.id <> p_attempt_id
  ) into v_previously_certified;

  if v_attempt.status <> 'in_progress' then
    select c.certificate_no into v_certificate_no
    from public.certificates c
    where c.attempt_id = p_attempt_id;

    v_final_status := case
      when v_previously_certified then 'retake'
      else v_attempt.status
    end;

    return query
    select v_attempt.score, v_attempt.total_questions,
      v_attempt.percentage, v_attempt.passed,
      case when v_previously_certified then null else v_certificate_no end,
      v_final_status;
    return;
  end if;

  select count(*)::integer into v_total
  from public.certification_exam_attempt_questions
  where attempt_id = p_attempt_id;

  select count(*)::integer into v_score
  from public.certification_exam_answers aa
  join private.question_answer_keys k
    on k.question_id = aa.question_id
   and k.correct_option_id = aa.selected_option_id
  where aa.attempt_id = p_attempt_id;

  v_percent := case
    when v_total > 0 then round((v_score::numeric / v_total::numeric) * 100, 2)
    else 0
  end;

  v_status := case
    when now() > v_attempt.expires_at then 'expired'
    else 'completed'
  end;
  v_passed := (v_status = 'completed' and v_percent >= v_exam.passing_score);
  v_final_status := case
    when v_previously_certified then 'retake'
    else v_status
  end;

  update public.certification_exam_attempts
  set score = v_score,
      total_questions = v_total,
      percentage = v_percent,
      passed = v_passed,
      status = v_status,
      completed_at = now()
  where id = p_attempt_id;

  if v_passed and not v_previously_certified then
    select coalesce(nullif(p.full_name,''), nullif(p.display_name,''), 'ผู้เข้าสอบ')
    into v_name
    from public.profiles p
    where p.id = v_user_id;

    v_name := coalesce(v_name, 'ผู้เข้าสอบ');

    insert into public.certificates (
      attempt_id, user_id, recipient_name, exam_title, issuer_name,
      score, total_questions, percentage
    )
    values (
      p_attempt_id, v_user_id, v_name, v_exam.title, v_exam.issuer_name,
      v_score, v_total, v_percent
    )
    on conflict (attempt_id) do nothing;

    select c.certificate_no into v_certificate_no
    from public.certificates c
    where c.attempt_id = p_attempt_id;
  end if;

  return query
  select v_score, v_total, v_percent, v_passed,
    case when v_previously_certified then null else v_certificate_no end,
    v_final_status;
end;
$function$;
