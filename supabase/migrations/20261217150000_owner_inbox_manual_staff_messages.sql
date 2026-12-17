
create table private.staff_messages (
  id bigint generated always as identity primary key,
  sender_user_id uuid not null references auth.users(id) on delete cascade,
  recipient_user_id uuid not null references auth.users(id) on delete cascade,
  subject text not null check (length(trim(subject)) between 3 and 160),
  message text not null check (length(trim(message)) between 5 and 5000),
  status text not null default 'pending' check (status in ('pending','replied')),
  reply text,
  replied_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  replied_at timestamptz,
  constraint staff_messages_reply_state_check check (
    (status='pending' and reply is null and replied_by is null and replied_at is null)
    or
    (status='replied' and reply is not null and replied_by is not null and replied_at is not null)
  )
);
alter table private.staff_messages enable row level security;
revoke all on private.staff_messages from public, anon, authenticated;
create index staff_messages_recipient_created_idx
  on private.staff_messages(recipient_user_id, created_at desc);
create index staff_messages_sender_created_idx
  on private.staff_messages(sender_user_id, created_at desc);

create or replace function public.staff_send_owner_message(p_subject text,p_message text)
returns bigint
language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
declare
  v_sender uuid := auth.uid();
  v_owner uuid;
  v_owner_count integer;
  v_role text;
  v_id bigint;
begin
  if v_sender is null then raise exception 'กรุณาเข้าสู่ระบบ'; end if;
  select r.role into v_role from private.staff_roles r
    where r.user_id=v_sender and r.status='active';
  if v_role not in ('admin','super_admin') then
    raise exception 'เฉพาะ Admin และ Super Admin ที่ส่งเรื่องถึง Owner ได้';
  end if;
  if length(trim(coalesce(p_subject,''))) not between 3 and 160 then
    raise exception 'หัวข้อต้องมีความยาว 3–160 ตัวอักษร';
  end if;
  if length(trim(coalesce(p_message,''))) not between 5 and 5000 then
    raise exception 'ข้อความต้องมีความยาว 5–5000 ตัวอักษร';
  end if;
  select count(*),min(r.user_id) into v_owner_count,v_owner
    from private.staff_roles r
    where r.role='owner' and r.status='active';
  if v_owner_count <> 1 then raise exception 'ระบบต้องมี Owner ที่ใช้งานได้เพียงหนึ่งบัญชี'; end if;
  insert into private.staff_messages(sender_user_id,recipient_user_id,subject,message)
    values(v_sender,v_owner,trim(p_subject),trim(p_message))
    returning id into v_id;
  insert into private.staff_notifications(user_id,title,message,action)
    values(v_owner,'มีข้อความใหม่จากผู้ดูแล',trim(p_subject),'staff_message');
  return v_id;
end;
$$;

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
  select m.id,m.sender_user_id,coalesce(p.display_name,u.email,'ผู้ดูแล'),
         r.role,m.subject,m.message,m.status,m.reply,m.created_at,m.replied_at
  from private.staff_messages m
  join auth.users u on u.id=m.sender_user_id
  left join public.profiles p on p.id=m.sender_user_id
  left join private.staff_roles r on r.user_id=m.sender_user_id
  where m.recipient_user_id=auth.uid()
  order by m.created_at desc limit 200;
end;
$$;

create or replace function public.staff_reply_owner_message(p_message_id bigint,p_reply text)
returns void
language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
declare v_sender uuid; v_subject text;
begin
  if not exists (
    select 1 from private.staff_roles r
    where r.user_id=auth.uid() and r.role='owner' and r.status='active'
  ) then raise exception 'เฉพาะ Owner เท่านั้น'; end if;
  if length(trim(coalesce(p_reply,''))) not between 2 and 5000 then
    raise exception 'คำตอบต้องมีความยาว 2–5000 ตัวอักษร';
  end if;
  update private.staff_messages m
  set status='replied',reply=trim(p_reply),replied_by=auth.uid(),replied_at=now()
  where m.id=p_message_id and m.recipient_user_id=auth.uid() and m.status='pending'
  returning m.sender_user_id,m.subject into v_sender,v_subject;
  if not found then raise exception 'ไม่พบข้อความที่รอคำตอบ'; end if;
  insert into private.staff_notifications(user_id,title,message,action)
  values(v_sender,'Owner ตอบกลับแล้ว',v_subject,'staff_message_reply');
end;
$$;

create or replace function public.staff_get_my_sent_messages()
returns table(id bigint,subject text,message text,status text,reply text,created_at timestamptz,replied_at timestamptz)
language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
begin
  if not exists (
    select 1 from private.staff_roles r
    where r.user_id=auth.uid() and r.role in ('admin','super_admin') and r.status='active'
  ) then raise exception 'เฉพาะ Admin และ Super Admin เท่านั้น'; end if;
  return query
  select m.id,m.subject,m.message,m.status,m.reply,m.created_at,m.replied_at
  from private.staff_messages m
  where m.sender_user_id=auth.uid()
  order by m.created_at desc limit 100;
end;
$$;

revoke all on function public.staff_send_owner_message(text,text) from public,anon,authenticated;
revoke all on function public.staff_get_owner_messages() from public,anon,authenticated;
revoke all on function public.staff_reply_owner_message(bigint,text) from public,anon,authenticated;
revoke all on function public.staff_get_my_sent_messages() from public,anon,authenticated;
grant execute on function public.staff_send_owner_message(text,text) to authenticated;
grant execute on function public.staff_get_owner_messages() to authenticated;
grant execute on function public.staff_reply_owner_message(bigint,text) to authenticated;
grant execute on function public.staff_get_my_sent_messages() to authenticated;

create or replace function private.log_staff_event(
  p_actor uuid,p_action text,p_target uuid,p_reason text,p_details jsonb default '{}'::jsonb
)
returns void
language plpgsql security definer
set search_path=pg_catalog,public,private
as $$
declare
  v_title text := 'แจ้งเตือนการจัดการผู้ดูแล';
  v_message text := p_action || case when coalesce(p_reason,'')='' then '' else ': '||p_reason end;
begin
  insert into private.staff_audit_log(actor_id,action,target_user_id,details)
  values(p_actor,p_action,p_target,coalesce(p_details,'{}'::jsonb)||jsonb_build_object('reason',p_reason));

  insert into private.staff_notifications(user_id,title,message,action)
  select distinct recipients.user_id,v_title,v_message,p_action
  from (
    select r.user_id from private.staff_roles r
    where r.role='owner' and r.status='active'
    union
    select p_target where p_target is not null
  ) recipients;
end;
$$;
