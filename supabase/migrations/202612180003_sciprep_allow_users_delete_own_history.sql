create policy "Delete own attempts"
on public.attempts
for delete
to authenticated
using ((select auth.uid()) = user_id);