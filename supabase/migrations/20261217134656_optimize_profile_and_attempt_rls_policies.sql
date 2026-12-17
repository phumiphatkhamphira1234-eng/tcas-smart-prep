-- Remove duplicate profile policies only after confirming identical predicates.
drop policy if exists "Students can read own profile" on public.profiles;
drop policy if exists "Students can update own profile" on public.profiles;

-- Cache auth identity once per statement instead of evaluating it for every row.
drop policy if exists "Read own answers" on public.attempt_answers;
create policy "Read own answers" on public.attempt_answers
  for select to authenticated
  using (exists (
    select 1 from public.attempts a
    where a.id = attempt_answers.attempt_id
      and a.user_id = (select auth.uid())
  ));

drop policy if exists "Read own attempt questions" on public.attempt_questions;
create policy "Read own attempt questions" on public.attempt_questions
  for select to authenticated
  using (exists (
    select 1 from public.attempts a
    where a.id = attempt_questions.attempt_id
      and a.user_id = (select auth.uid())
  ));

drop policy if exists "Read own attempts" on public.attempts;
create policy "Read own attempts" on public.attempts
  for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "Students can insert own practice" on public.practice_sessions;
create policy "Students can insert own practice" on public.practice_sessions
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

drop policy if exists "Students can read own practice" on public.practice_sessions;
create policy "Students can read own practice" on public.practice_sessions
  for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "Students can insert own profile" on public.profiles;
create policy "Students can insert own profile" on public.profiles
  for insert to authenticated
  with check ((select auth.uid()) = id);

drop policy if exists "Users read own profile" on public.profiles;
create policy "Users read own profile" on public.profiles
  for select to authenticated
  using ((select auth.uid()) = id);

drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile" on public.profiles
  for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);
