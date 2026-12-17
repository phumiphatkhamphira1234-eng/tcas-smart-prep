alter table private.staff_email_outbox drop constraint if exists staff_email_outbox_status_check;
alter table private.staff_email_outbox add constraint staff_email_outbox_status_check
 check (status in ('pending','sending','sent','failed'));

create or replace function public.staff_claim_email_batch(p_limit integer default 25)
returns table(id bigint,recipient_email text,subject text,body text,attempts integer)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if coalesce(auth.jwt()->>'role','')<>'service_role' then raise exception 'เฉพาะระบบส่งอีเมลเท่านั้น'; end if;
 return query
 with picked as (
  select q.id from private.staff_email_outbox q where q.status='pending'
  order by q.created_at for update skip locked
  limit greatest(1,least(coalesce(p_limit,25),100))
 )
 update private.staff_email_outbox q set status='sending',attempts=q.attempts+1
 from picked where q.id=picked.id
 returning q.id,q.recipient_email,q.subject,q.body,q.attempts;
end; $$;

create or replace function public.staff_complete_email(p_id bigint,p_success boolean,p_error text default null)
returns void language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if coalesce(auth.jwt()->>'role','')<>'service_role' then raise exception 'เฉพาะระบบส่งอีเมลเท่านั้น'; end if;
 update private.staff_email_outbox
 set status=case when p_success then 'sent' when attempts<5 then 'pending' else 'failed' end,
     sent_at=case when p_success then now() else sent_at end,
     last_error=case when p_success then null else left(coalesce(p_error,'ส่งอีเมลไม่สำเร็จ'),1000) end
 where id=p_id and status='sending';
 if not found then raise exception 'ไม่พบรายการอีเมลที่กำลังส่ง'; end if;
end; $$;

revoke all on function public.staff_claim_email_batch(integer) from public,anon,authenticated;
revoke all on function public.staff_complete_email(bigint,boolean,text) from public,anon,authenticated;
grant execute on function public.staff_claim_email_batch(integer) to service_role;
grant execute on function public.staff_complete_email(bigint,boolean,text) to service_role;
