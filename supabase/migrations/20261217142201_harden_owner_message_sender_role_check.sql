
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
  if coalesce(v_role,'') not in ('admin','super_admin') then
    raise exception 'เฉพาะ Admin และ Super Admin ที่ส่งเรื่องถึง Owner ได้';
  end if;
  if length(trim(coalesce(p_subject,''))) not between 3 and 160 then
    raise exception 'หัวข้อต้องมีความยาว 3–160 ตัวอักษร';
  end if;
  if length(trim(coalesce(p_message,''))) not between 5 and 5000 then
    raise exception 'ข้อความต้องมีความยาว 5–5000 ตัวอักษร';
  end if;
  select count(*) into v_owner_count
    from private.staff_roles r where r.role='owner' and r.status='active';
  if v_owner_count <> 1 then raise exception 'ระบบต้องมี Owner ที่ใช้งานได้เพียงหนึ่งบัญชี'; end if;
  select r.user_id into v_owner
    from private.staff_roles r where r.role='owner' and r.status='active';
  insert into private.staff_messages(sender_user_id,recipient_user_id,subject,message)
    values(v_sender,v_owner,trim(p_subject),trim(p_message))
    returning id into v_id;
  insert into private.staff_notifications(user_id,title,message,action)
    values(v_owner,'มีข้อความใหม่จากผู้ดูแล',trim(p_subject),'staff_message');
  return v_id;
end;
$$;
