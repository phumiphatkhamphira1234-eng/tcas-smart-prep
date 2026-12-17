-- Restore only the table-level SELECT grants required by the current client.
-- Existing RLS policies remain enabled and continue to constrain visible rows.
grant select on table public.subjects to anon, authenticated;
grant select on table public.questions, public.question_options to authenticated;
grant select on table public.attempts, public.attempt_questions, public.attempt_answers to authenticated;
