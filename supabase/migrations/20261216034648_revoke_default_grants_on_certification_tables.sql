-- Remove broad default table grants from newly created application tables.
revoke all privileges on table public.review_schedule from public, anon, authenticated;
revoke all privileges on table public.certification_exams from public, anon, authenticated;
revoke all privileges on table public.certification_exam_attempts from public, anon, authenticated;
revoke all privileges on table public.certification_exam_attempt_questions from public, anon, authenticated;
revoke all privileges on table public.certification_exam_answers from public, anon, authenticated;
revoke all privileges on table public.certificates from public, anon, authenticated;
revoke all privileges on table private.question_answer_keys from public, anon, authenticated;

grant select on public.review_schedule to authenticated;
grant select on public.certification_exams to anon, authenticated;
grant select on public.certification_exam_attempts to authenticated;
grant select on public.certification_exam_attempt_questions to authenticated;
grant select on public.certification_exam_answers to authenticated;
grant select on public.certificates to authenticated;
