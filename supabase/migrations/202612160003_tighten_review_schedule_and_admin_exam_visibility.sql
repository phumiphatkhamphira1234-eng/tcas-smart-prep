-- Keep review schedules server-managed and allow administrators to read draft exams.
drop policy if exists "Update own review schedule" on public.review_schedule;
revoke update on public.review_schedule from authenticated;

drop policy if exists "Read published certification exams" on public.certification_exams;
create policy "Read published exams and admin drafts" on public.certification_exams
for select to anon, authenticated
using (
  status = 'published'
  or (
    (select auth.uid()) is not null
    and coalesce(auth.jwt()->'app_metadata'->>'role','') = 'admin'
  )
);

create index if not exists certification_attempt_questions_question_idx
  on public.certification_exam_attempt_questions(question_id);
create index if not exists certification_answers_selected_option_idx
  on public.certification_exam_answers(selected_option_id);
create index if not exists certification_exams_subject_status_idx
  on public.certification_exams(subject_id,status);
create index if not exists attempts_subject_idx
  on public.attempts(subject_id);
create index if not exists practice_sessions_user_created_idx
  on public.practice_sessions(user_id,created_at desc);
