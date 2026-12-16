-- Additive migration: certification exams, certificates, and spaced repetition.
-- Existing tables and rows are intentionally preserved.

create table if not exists public.review_schedule (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  question_id uuid not null references public.questions(id) on delete cascade,
  interval_days integer not null default 1 check (interval_days >= 1),
  ease_factor numeric(4,2) not null default 2.50 check (ease_factor >= 1.30),
  repetitions integer not null default 0 check (repetitions >= 0),
  due_at timestamptz not null default (now() + interval '1 day'),
  last_reviewed_at timestamptz,
  last_correct boolean,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (user_id, question_id)
);

create index if not exists review_schedule_due_idx
  on public.review_schedule(user_id, due_at);

alter table public.review_schedule enable row level security;
drop policy if exists "Read own review schedule" on public.review_schedule;
create policy "Read own review schedule" on public.review_schedule
  for select to authenticated using ((select auth.uid()) = user_id);
drop policy if exists "Update own review schedule" on public.review_schedule;
create policy "Update own review schedule" on public.review_schedule
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

grant select, update on public.review_schedule to authenticated;

create or replace function private.update_review_schedule()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
begin
  insert into public.review_schedule (
    user_id, question_id, interval_days, ease_factor, repetitions,
    due_at, last_reviewed_at, last_correct, updated_at
  )
  select
    a.user_id,
    new.question_id,
    1,
    2.50,
    case when new.is_correct then 1 else 0 end,
    now() + interval '1 day',
    now(),
    new.is_correct,
    now()
  from public.attempts a
  where a.id = new.attempt_id
  on conflict (user_id, question_id) do update
  set
    interval_days = case
      when new.is_correct = false then 1
      when public.review_schedule.repetitions = 0 then 1
      when public.review_schedule.repetitions = 1 then 3
      else greatest(1, round(public.review_schedule.interval_days *
                             public.review_schedule.ease_factor)::integer)
    end,
    repetitions = case
      when new.is_correct then public.review_schedule.repetitions + 1
      else 0
    end,
    ease_factor = greatest(
      1.30,
      public.review_schedule.ease_factor +
        case when new.is_correct then 0.10 else -0.20 end
    ),
    due_at = now() + make_interval(days =>
      case
        when new.is_correct = false then 1
        when public.review_schedule.repetitions = 0 then 1
        when public.review_schedule.repetitions = 1 then 3
        else greatest(1, round(public.review_schedule.interval_days *
                               public.review_schedule.ease_factor)::integer)
      end
    ),
    last_reviewed_at = now(),
    last_correct = new.is_correct,
    updated_at = now();

  return new;
end;
$$;

revoke all on function private.update_review_schedule() from public, anon, authenticated;
drop trigger if exists trg_update_review_schedule on public.attempt_answers;
create trigger trg_update_review_schedule
  after insert on public.attempt_answers
  for each row execute function private.update_review_schedule();

create table if not exists public.certification_exams (
  id uuid primary key default gen_random_uuid(),
  subject_id uuid not null references public.subjects(id),
  title text not null,
  description text,
  duration_minutes integer not null check (duration_minutes between 1 and 300),
  question_count integer not null check (question_count between 1 and 200),
  passing_score numeric(5,2) not null default 60 check (passing_score between 0 and 100),
  difficulty text check (difficulty in ('easy','medium','hard') or difficulty is null),
  issuer_name text not null default 'TCAS SMART PREP',
  status text not null default 'draft' check (status in ('draft','published','archived')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.certification_exams enable row level security;
drop policy if exists "Read published certification exams" on public.certification_exams;
create policy "Read published certification exams" on public.certification_exams
  for select to anon, authenticated using (status = 'published');
grant select on public.certification_exams to anon, authenticated;

create table if not exists public.certification_exam_attempts (
  id uuid primary key default gen_random_uuid(),
  exam_id uuid not null references public.certification_exams(id),
  user_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'in_progress'
    check (status in ('in_progress','completed','expired')),
  score integer,
  total_questions integer not null,
  percentage numeric(5,2),
  passed boolean,
  started_at timestamptz not null default now(),
  expires_at timestamptz not null,
  completed_at timestamptz
);

create index if not exists certification_attempts_user_idx
  on public.certification_exam_attempts(user_id, started_at desc);

create table if not exists public.certification_exam_attempt_questions (
  attempt_id uuid not null references public.certification_exam_attempts(id) on delete cascade,
  question_id uuid not null references public.questions(id),
  position integer not null,
  primary key (attempt_id, question_id),
  unique (attempt_id, position)
);

create table if not exists public.certification_exam_answers (
  id uuid primary key default gen_random_uuid(),
  attempt_id uuid not null,
  question_id uuid not null,
  selected_option_id uuid not null references public.question_options(id),
  answered_at timestamptz not null default now(),
  unique (attempt_id, question_id),
  foreign key (attempt_id, question_id)
    references public.certification_exam_attempt_questions(attempt_id, question_id)
    on delete cascade
);

create table if not exists public.certificates (
  id uuid primary key default gen_random_uuid(),
  attempt_id uuid not null unique references public.certification_exam_attempts(id),
  user_id uuid not null references auth.users(id) on delete cascade,
  certificate_no text not null unique default upper(substr(replace(gen_random_uuid()::text,'-',''),1,16)),
  recipient_name text not null,
  exam_title text not null,
  issuer_name text not null,
  score integer not null,
  total_questions integer not null,
  percentage numeric(5,2) not null,
  issued_at timestamptz not null default now()
);

create index if not exists certificates_user_idx
  on public.certificates(user_id, issued_at desc);

alter table public.certification_exam_attempts enable row level security;
alter table public.certification_exam_attempt_questions enable row level security;
alter table public.certification_exam_answers enable row level security;
alter table public.certificates enable row level security;

drop policy if exists "Read own certification attempts" on public.certification_exam_attempts;
create policy "Read own certification attempts" on public.certification_exam_attempts
  for select to authenticated using ((select auth.uid()) = user_id);

drop policy if exists "Read own certification attempt questions" on public.certification_exam_attempt_questions;
create policy "Read own certification attempt questions" on public.certification_exam_attempt_questions
  for select to authenticated using (
    exists (
      select 1 from public.certification_exam_attempts a
      where a.id = certification_exam_attempt_questions.attempt_id
        and a.user_id = (select auth.uid())
    )
  );

drop policy if exists "Read own certification answers" on public.certification_exam_answers;
create policy "Read own certification answers" on public.certification_exam_answers
  for select to authenticated using (
    exists (
      select 1 from public.certification_exam_attempts a
      where a.id = certification_exam_answers.attempt_id
        and a.user_id = (select auth.uid())
    )
  );

drop policy if exists "Read own certificates" on public.certificates;
create policy "Read own certificates" on public.certificates
  for select to authenticated using ((select auth.uid()) = user_id);

grant select on public.certification_exam_attempts to authenticated;
grant select on public.certification_exam_attempt_questions to authenticated;
grant select on public.certification_exam_answers to authenticated;
grant select on public.certificates to authenticated;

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
  if v_user_id is null then
    raise exception 'กรุณาเข้าสู่ระบบก่อนเริ่มสอบ';
  end if;

  select * into v_exam
  from public.certification_exams
  where id = p_exam_id and status = 'published';

  if not found then
    raise exception 'ไม่พบรายการสอบหรือยังไม่เปิดสอบ';
  end if;

  if exists (
    select 1 from public.certification_exam_attempts a
    where a.user_id = v_user_id and a.exam_id = p_exam_id
      and a.status = 'in_progress'
  ) then
    raise exception 'มีการสอบรายการนี้ที่ยังไม่สิ้นสุด';
  end if;

  select array_agg(q.id order by q.random_order)
  into v_ids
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

  insert into public.certification_exam_attempts (
    exam_id, user_id, total_questions, expires_at
  ) values (
    p_exam_id, v_user_id, v_exam.question_count, v_expires_at
  ) returning id into v_attempt_id;

  insert into public.certification_exam_attempt_questions(attempt_id, question_id, position)
  select v_attempt_id, x.question_id, x.position::integer
  from unnest(v_ids) with ordinality as x(question_id, position);

  return query select v_attempt_id, v_expires_at;
end;
$$;

create or replace function public.submit_certification_answer(
  p_attempt_id uuid,
  p_question_id uuid,
  p_option_id uuid
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_user_id uuid := auth.uid();
begin
  if v_user_id is null then
    raise exception 'กรุณาเข้าสู่ระบบก่อนส่งคำตอบ';
  end if;

  if not exists (
    select 1 from public.certification_exam_attempts a
    where a.id = p_attempt_id
      and a.user_id = v_user_id
      and a.status = 'in_progress'
      and now() <= a.expires_at
  ) then
    raise exception 'หมดเวลาสอบหรือไม่พบรายการสอบที่กำลังทำ';
  end if;

  if not exists (
    select 1 from public.certification_exam_attempt_questions aq
    where aq.attempt_id = p_attempt_id and aq.question_id = p_question_id
  ) then
    raise exception 'ข้อสอบนี้ไม่ได้อยู่ในการสอบครั้งนี้';
  end if;

  if not exists (
    select 1 from public.question_options o
    where o.id = p_option_id and o.question_id = p_question_id
  ) then
    raise exception 'ตัวเลือกคำตอบไม่ถูกต้อง';
  end if;

  insert into public.certification_exam_answers(attempt_id, question_id, selected_option_id)
  values (p_attempt_id, p_question_id, p_option_id)
  on conflict (attempt_id, question_id) do update
    set selected_option_id = excluded.selected_option_id,
        answered_at = now();
end;
$$;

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

  if not found then
    raise exception 'ไม่พบรายการสอบ';
  end if;

  if v_attempt.status <> 'in_progress' then
    select c.certificate_no into v_certificate_no
    from public.certificates c where c.attempt_id = p_attempt_id;
    return query select v_attempt.score, v_attempt.total_questions,
      v_attempt.percentage, v_attempt.passed,
      v_certificate_no, v_attempt.status;
    return;
  end if;

  select * into v_exam from public.certification_exams where id = v_attempt.exam_id;

  select count(*)::integer into v_total
  from public.certification_exam_attempt_questions
  where attempt_id = p_attempt_id;

  select count(*)::integer into v_score
  from public.certification_exam_answers aa
  join private.question_answer_keys k
    on k.question_id = aa.question_id
   and k.correct_option_id = aa.selected_option_id
  where aa.attempt_id = p_attempt_id;

  v_percent := case when v_total > 0
    then round((v_score::numeric / v_total::numeric) * 100, 2)
    else 0 end;
  v_passed := v_percent >= v_exam.passing_score;
  v_status := case when now() > v_attempt.expires_at then 'expired' else 'completed' end;

  update public.certification_exam_attempts
  set score = v_score,
      total_questions = v_total,
      percentage = v_percent,
      passed = v_passed,
      status = v_status,
      completed_at = now()
  where id = p_attempt_id;

  if v_passed then
    select coalesce(nullif(p.full_name,''), nullif(p.display_name,''), 'ผู้เข้าสอบ')
    into v_name
    from public.profiles p where p.id = v_user_id;
    v_name := coalesce(v_name, 'ผู้เข้าสอบ');

    insert into public.certificates (
      attempt_id, user_id, recipient_name, exam_title, issuer_name,
      score, total_questions, percentage
    ) values (
      p_attempt_id, v_user_id, v_name, v_exam.title, v_exam.issuer_name,
      v_score, v_total, v_percent
    )
    on conflict (attempt_id) do nothing;

    select c.certificate_no into v_certificate_no
    from public.certificates c where c.attempt_id = p_attempt_id;
  end if;

  return query select v_score, v_total, v_percent, v_passed,
    v_certificate_no, v_status;
end;
$$;

create or replace function public.verify_certificate(p_certificate_no text)
returns table(
  certificate_number text,
  recipient_name text,
  exam_title text,
  issuer_name text,
  score integer,
  total_questions integer,
  percentage numeric,
  issued_at timestamptz
)
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select c.certificate_no, c.recipient_name, c.exam_title, c.issuer_name,
         c.score, c.total_questions, c.percentage, c.issued_at
  from public.certificates c
  where upper(c.certificate_no) = upper(trim(p_certificate_no))
  limit 1;
$$;

-- Only authenticated users may invoke exam lifecycle functions.
revoke all on function public.start_certification_exam(uuid) from public, anon;
revoke all on function public.submit_certification_answer(uuid, uuid, uuid) from public, anon;
revoke all on function public.finish_certification_exam(uuid) from public, anon;
grant execute on function public.start_certification_exam(uuid) to authenticated;
grant execute on function public.submit_certification_answer(uuid, uuid, uuid) to authenticated;
grant execute on function public.finish_certification_exam(uuid) to authenticated;

-- Public verification returns certificate display fields only, never account identifiers.
revoke all on function public.verify_certificate(text) from public;
grant execute on function public.verify_certificate(text) to anon, authenticated;

-- Tighten existing RPCs without removing them; the auth trigger still runs as its owner.
revoke all on function public.create_attempt(uuid, uuid[]) from public, anon;
revoke all on function public.submit_answer(uuid, uuid, uuid) from public, anon;
revoke all on function public.finish_attempt(uuid) from public, anon;
revoke all on function public.handle_new_user() from public, anon, authenticated;
grant execute on function public.create_attempt(uuid, uuid[]) to authenticated;
grant execute on function public.submit_answer(uuid, uuid, uuid) to authenticated;
grant execute on function public.finish_attempt(uuid) to authenticated;

notify pgrst, 'reload schema';
