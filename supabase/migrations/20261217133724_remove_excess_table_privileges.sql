-- Remove table-level privileges that browser roles do not need.
-- Keep the explicit SELECT grants and existing RLS policies intact.
revoke truncate, trigger, references on table
  public.subjects,
  public.questions,
  public.question_options,
  public.attempts,
  public.attempt_questions,
  public.attempt_answers
from anon, authenticated;
