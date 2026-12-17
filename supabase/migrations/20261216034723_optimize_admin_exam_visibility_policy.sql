drop policy if exists "Read published exams and admin drafts" on public.certification_exams;
create policy "Read published exams and admin drafts" on public.certification_exams
for select to anon, authenticated
using (
  status = 'published'
  or (
    (select auth.uid()) is not null
    and coalesce(((select auth.jwt())->'app_metadata'->>'role'),'') = 'admin'
  )
);
