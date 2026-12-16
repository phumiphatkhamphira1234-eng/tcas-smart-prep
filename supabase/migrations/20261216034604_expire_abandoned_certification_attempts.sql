-- Expire abandoned timed attempts so they cannot block a later sitting.
create or replace function public.start_certification_exam(p_exam_id uuid)
returns table(attempt_id uuid, expires_at timestamptz)
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_user_id uuid := auth.uid();
  v_exam public.certification_exams%rowtype;
  v_ids uuid[];
  v_attempt_id uuid;
  v_expires_at timestamptz;
begin
  if v_user_id is null then raise exception 'กรุณาเข้าสู่ระบบก่อนเริ่มสอบ'; end if;

  select * into v_exam from public.certification_exams
  where id=p_exam_id and status='published';
  if not found then raise exception 'ไม่พบรายการสอบหรือยังไม่เปิดสอบ'; end if;

  update public.certification_exam_attempts
  set status='expired', passed=false, completed_at=now()
  where user_id=v_user_id and exam_id=p_exam_id
    and status='in_progress' and expires_at <= now();

  if exists (
    select 1 from public.certification_exam_attempts a
    where a.user_id=v_user_id and a.exam_id=p_exam_id and a.status='in_progress'
  ) then raise exception 'มีการสอบรายการนี้ที่ยังไม่สิ้นสุด'; end if;

  select array_agg(q.id order by q.random_order) into v_ids
  from (
    select q.id, random() as random_order
    from public.questions q
    where q.subject_id=v_exam.subject_id and q.status='published'
      and (v_exam.difficulty is null or q.difficulty=v_exam.difficulty)
    order by random() limit v_exam.question_count
  ) q;

  if coalesce(cardinality(v_ids),0) <> v_exam.question_count then
    raise exception 'คลังข้อสอบยังมีข้อสอบที่เผยแพร่ไม่เพียงพอสำหรับการสอบนี้';
  end if;

  v_expires_at := now()+make_interval(mins=>v_exam.duration_minutes);
  insert into public.certification_exam_attempts(exam_id,user_id,total_questions,expires_at)
  values(p_exam_id,v_user_id,v_exam.question_count,v_expires_at)
  returning id into v_attempt_id;

  insert into public.certification_exam_attempt_questions(attempt_id,question_id,position)
  select v_attempt_id,x.question_id,x.position::integer
  from unnest(v_ids) with ordinality as x(question_id,position);

  return query select v_attempt_id,v_expires_at;
end;
$$;
revoke all on function public.start_certification_exam(uuid) from public,anon;
grant execute on function public.start_certification_exam(uuid) to authenticated;
