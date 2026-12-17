
create or replace function public.staff_get_owner_messages()
returns table(
  id bigint,sender_user_id uuid,sender_name text,sender_role text,
  subject text,message text,status text,reply text,created_at timestamptz,replied_at timestamptz
)
language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
begin
  if not exists (
    select 1 from private.staff_roles r
    where r.user_id=auth.uid() and r.role='owner' and r.status='active'
  ) then raise exception 'เฉพาะ Owner เท่านั้น'; end if;
  return query
  select m.id,m.sender_user_id,coalesce(nullif(p.display_name,''),'ผู้ดูแล'),
         r.role,m.subject,m.message,m.status,m.reply,m.created_at,m.replied_at
  from private.staff_messages m
  left join public.profiles p on p.id=m.sender_user_id
  left join private.staff_roles r on r.user_id=m.sender_user_id
  where m.recipient_user_id=auth.uid()
  order by m.created_at desc limit 200;
end;
$$;
