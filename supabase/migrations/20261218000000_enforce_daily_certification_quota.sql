-- Enforce the daily certification quota across all subjects.
-- Attempts for a subject already passed by this user do not consume quota.
alter table public.certification_exam_attempts
  add column if not exists quota_consumed boolean not null default false;

create index if not exists certification_attempts_user_started_quota_idx
  on public.certification_exam_attempts (user_id, started_at)
  where quota_consumed = true;

create or replace function public.start_certification_exam(p_exam_id uuid)
returns table(attempt_id uuid, expires_at timestamptz)
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $function$
declare
  v_user_id uuid := auth.uid();
  v_exam public.certification_exams%rowtype;
  v_ids uuid[];
  v_attempt_id uuid;
  v_expires_at timestamptz;
  v_day_start timestamptz;
  v_day_end timestamptz;
  v_subject_already_passed boolean := false;
  v_used_today integer := 0;
  v_consume_quota boolean := false;
begin
  if v_user_id is null then
    raise exception 'กรุณาเข้าสู่ระบบก่อนเริ่มสอบ';
  end if;

  -- Serialize starts per account to prevent parallel requests bypassing quota.
  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));

  select * into v_exam
  from public.certification_exams
  where id = p_exam_id and status = 'published';

  if not found then
    raise exception 'ไม่พบรายการสอบหรือยังไม่เปิดสอบ';
  end if;

  v_day_start := date_trunc('day', timezone('Asia/Bangkok', now())) at time zone 'Asia/Bangkok';
  v_day_end := v_day_start + interval '1 day';

  select exists (
    select 1
    from public.certificates c
    join public.certification_exam_attempts ca on ca.id = c.attempt_id
    join public.certification_exams ce on ce.id = ca.exam_id
    where c.user_id = v_user_id
      and ce.subject_id = v_exam.subject_id
  ) into v_subject_already_passed;

  if not v_subject_already_passed then
    v_consume_quota := true;

    select count(*)::integer into v_used_today
    from public.certification_exam_attempts a
    where a.user_id = v_user_id
      and a.quota_consumed = true
      and a.started_at >= v_day_start
      and a.started_at < v_day_end;

    if v_used_today >= 3 then
      raise exception 'คุณใช้สิทธิ์สอบเพื่อรับเกียรติบัตรครบ 3 ครั้งของวันนี้แล้ว';
    end if;
  end if;

  update public.certification_exam_attempts
  set status = 'expired', passed = false, completed_at = now()
  where user_id = v_user_id
    and exam_id = p_exam_id
    and status = 'in_progress'
    and expires_at <= now();

  if exists (
    select 1 from public.certification_exam_attempts a
    where a.user_id = v_user_id
      and a.exam_id = p_exam_id
      and a.status = 'in_progress'
  ) then
    raise exception 'มีการสอบรายการนี้ที่ยังไม่สิ้นสุด';
  end if;

  select array_agg(q.id order by q.random_order) into v_ids
  from (
    select q.id, random() as random_order
    from public.questions q
    where q.subject_id = v_exam.subject_id
      and q.status = 'published'
      and (v_exam.difficulty is null or q.difficulty = v_exam.difficulty)
    order by random()
    limit v_exam.question_count
  ) q;

  if coalesce(cardinality(v_ids), 0) <> v_exam.question_count then
    raise exception 'คลังข้อสอบยังมีข้อสอบที่เผยแพร่ไม่เพียงพอสำหรับการสอบนี้';
  end if;

  v_expires_at := now() + make_interval(mins => v_exam.duration_minutes);

  insert into public.certification_exam_attempts(
    exam_id, user_id, total_questions, expires_at, quota_consumed
  )
  values (
    p_exam_id, v_user_id, v_exam.question_count, v_expires_at, v_consume_quota
  )
  returning id into v_attempt_id;

  insert into public.certification_exam_attempt_questions(attempt_id, question_id, position)
  select v_attempt_id, x.question_id, x.position::integer
  from unnest(v_ids) with ordinality as x(question_id, position);

  return query select v_attempt_id, v_expires_at;
end;
$function$;

comment on column public.certification_exam_attempts.quota_consumed is
  'True when this attempt used one of the account daily 3 certification attempts (Bangkok time). Passed-subject retakes are excluded.';
