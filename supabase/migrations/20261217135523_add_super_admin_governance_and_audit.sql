-- Super Admin governance: roles, approval voting, audit trail, and notification queues.
create table if not exists private.staff_roles (
  user_id uuid primary key references auth.users(id) on delete restrict,
  role text not null check (role in ('owner','super_admin','admin')),
  status text not null default 'active' check (status in ('active','suspended')),
  permissions jsonb not null default '{}'::jsonb check (jsonb_typeof(permissions)='object'),
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint owner_cannot_be_suspended check (role <> 'owner' or status='active')
);
create unique index if not exists staff_roles_single_owner
  on private.staff_roles ((role)) where role='owner';
create table if not exists private.staff_role_requests (
  id uuid primary key default gen_random_uuid(),
  action text not null check (action in ('add_super_admin','remove_super_admin')),
  target_user_id uuid not null references auth.users(id) on delete restrict,
  reason text not null check (length(trim(reason)) >= 5),
  status text not null default 'pending' check (status in ('pending','approved','rejected','cancelled')),
  requested_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);
create index if not exists staff_role_requests_pending_idx on private.staff_role_requests (status, created_at desc);
create table if not exists private.staff_role_votes (
  request_id uuid not null references private.staff_role_requests(id) on delete cascade,
  voter_id uuid not null references auth.users(id) on delete restrict,
  approve boolean not null,
  voted_at timestamptz not null default now(),
  primary key (request_id, voter_id)
);
create table if not exists private.staff_audit_log (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id) on delete set null,
  action text not null,
  target_user_id uuid references auth.users(id) on delete set null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists staff_audit_log_created_idx on private.staff_audit_log (created_at desc);
create table if not exists private.staff_notifications (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  title text not null,
  message text not null,
  action text not null,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists staff_notifications_user_idx on private.staff_notifications (user_id, created_at desc);
create table if not exists private.staff_email_outbox (
  id bigint generated always as identity primary key,
  recipient_user_id uuid references auth.users(id) on delete set null,
  recipient_email text not null,
  subject text not null,
  body text not null,
  status text not null default 'pending' check (status in ('pending','sent','failed')),
  attempts integer not null default 0,
  created_at timestamptz not null default now(),
  sent_at timestamptz,
  last_error text
);
create index if not exists staff_email_outbox_pending_idx on private.staff_email_outbox (status, created_at) where status='pending';
alter table private.staff_roles enable row level security;
alter table private.staff_role_requests enable row level security;
alter table private.staff_role_votes enable row level security;
alter table private.staff_audit_log enable row level security;
alter table private.staff_notifications enable row level security;
alter table private.staff_email_outbox enable row level security;
revoke all on schema private from anon, authenticated;
revoke all on all tables in schema private from anon, authenticated;
revoke all on all sequences in schema private from anon, authenticated;
create or replace function private.log_staff_event(p_actor uuid,p_action text,p_target uuid,p_reason text,p_details jsonb default '{}'::jsonb)
returns void language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_title text := 'แจ้งเตือนการจัดการผู้ดูแล'; v_message text := p_action || case when coalesce(p_reason,'')='' then '' else ': '||p_reason end;
begin
 insert into private.staff_audit_log(actor_id,action,target_user_id,details)
 values(p_actor,p_action,p_target,coalesce(p_details,'{}'::jsonb)||jsonb_build_object('reason',p_reason));
 insert into private.staff_notifications(user_id,title,message,action)
 select distinct recipients.user_id,v_title,v_message,p_action
 from (select r.user_id from private.staff_roles r where r.role in ('owner','super_admin') and r.status='active'
       union select p_target where p_target is not null) recipients;
 insert into private.staff_email_outbox(recipient_user_id,recipient_email,subject,body)
 select distinct recipients.user_id,u.email,v_title,v_message
 from (select r.user_id from private.staff_roles r where r.role in ('owner','super_admin') and r.status='active'
       union select p_target where p_target is not null) recipients
 join auth.users u on u.id=recipients.user_id where u.email is not null and length(trim(u.email))>0;
end; $$;
create or replace function public.staff_get_console()
returns table(user_id uuid,display_name text,role text,status text,permissions jsonb,pending_requests bigint,created_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์เข้าถึงหน้าจัดการผู้ดูแล'; end if;
 return query select u.id,coalesce(nullif(btrim(p.full_name),''),nullif(btrim(p.display_name),''),'ผู้ใช้')::text,
 r.role,r.status,r.permissions,(select count(*) from private.staff_role_requests q where q.status='pending'),r.created_at
 from auth.users u join private.staff_roles r on r.user_id=u.id left join public.profiles p on p.id=u.id
 order by case r.role when 'owner' then 1 when 'super_admin' then 2 else 3 end,r.created_at;
end; $$;
create or replace function public.staff_get_role_requests()
returns table(request_id uuid,action text,target_user_id uuid,target_name text,reason text,status text,requested_by uuid,requested_at timestamptz,yes_votes bigint,no_votes bigint,eligible_votes bigint)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ดูคำขอ'; end if;
 return query select q.id,q.action,q.target_user_id,coalesce(nullif(btrim(p.full_name),''),nullif(btrim(p.display_name),''),'ผู้ใช้')::text,
 q.reason,q.status,q.requested_by,q.created_at,
 (select count(*) from private.staff_role_votes v where v.request_id=q.id and v.approve),
 (select count(*) from private.staff_role_votes v where v.request_id=q.id and not v.approve),
 (select count(*) from private.staff_roles r where r.role in ('owner','super_admin') and r.status='active' and r.user_id<>q.target_user_id)
 from private.staff_role_requests q left join public.profiles p on p.id=q.target_user_id
 order by (q.status='pending') desc,q.created_at desc;
end; $$;
create or replace function public.staff_request_super_admin(p_target_user_id uuid,p_action text,p_reason text)
returns uuid language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_id uuid;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'เฉพาะ Owner หรือ Super Admin เท่านั้น'; end if;
 if p_target_user_id is null or p_target_user_id=auth.uid() then raise exception 'บัญชีเป้าหมายไม่ถูกต้อง'; end if;
 if p_action not in ('add_super_admin','remove_super_admin') then raise exception 'ประเภทคำขอไม่ถูกต้อง'; end if;
 if length(trim(coalesce(p_reason,'')))<5 then raise exception 'กรุณาระบุเหตุผลอย่างน้อย 5 ตัวอักษร'; end if;
 if p_action='add_super_admin' and exists(select 1 from private.staff_roles where user_id=p_target_user_id and role in ('owner','super_admin') and status='active')
 then raise exception 'บัญชีนี้เป็น Super Admin หรือ Owner อยู่แล้ว'; end if;
 if p_action='remove_super_admin' and not exists(select 1 from private.staff_roles where user_id=p_target_user_id and role='super_admin' and status='active')
 then raise exception 'ไม่พบ Super Admin ที่ใช้งานอยู่'; end if;
 if exists(select 1 from private.staff_role_requests where target_user_id=p_target_user_id and action=p_action and status='pending')
 then raise exception 'มีคำขอที่รอการลงมติสำหรับบัญชีนี้อยู่แล้ว'; end if;
 insert into private.staff_role_requests(action,target_user_id,reason,requested_by) values(p_action,p_target_user_id,trim(p_reason),auth.uid()) returning id into v_id;
 perform private.log_staff_event(auth.uid(),'request_'||p_action,p_target_user_id,trim(p_reason),jsonb_build_object('request_id',v_id));
 return v_id;
end; $$;
create or replace function public.staff_vote_super_admin(p_request_id uuid,p_approve boolean)
returns text language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_request private.staff_role_requests%rowtype; v_eligible integer; v_yes integer; v_no integer; v_threshold integer; v_result text;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'เฉพาะ Owner หรือ Super Admin เท่านั้น'; end if;
 select * into v_request from private.staff_role_requests where id=p_request_id for update;
 if not found or v_request.status<>'pending' then raise exception 'ไม่พบคำขอที่รอการลงมติ'; end if;
 if auth.uid()=v_request.target_user_id then raise exception 'ผู้ถูกเสนอชื่อไม่มีสิทธิ์ลงมติในคำขอของตนเอง'; end if;
 select count(*) into v_eligible from private.staff_roles r where r.role in ('owner','super_admin') and r.status='active' and r.user_id<>v_request.target_user_id;
 if v_eligible<1 then raise exception 'ไม่มีผู้มีสิทธิ์ลงมติ'; end if;
 insert into private.staff_role_votes(request_id,voter_id,approve) values(p_request_id,auth.uid(),p_approve);
 select count(*) filter(where approve),count(*) filter(where not approve) into v_yes,v_no from private.staff_role_votes where request_id=p_request_id;
 v_threshold := (v_eligible/2)+1;
 if v_yes>=v_threshold then
  if v_request.action='add_super_admin' then
   insert into private.staff_roles(user_id,role,status,permissions,created_by) values(v_request.target_user_id,'super_admin','active','{}'::jsonb,auth.uid())
   on conflict(user_id) do update set role='super_admin',status='active',permissions='{}'::jsonb,updated_at=now();
  else delete from private.staff_roles where user_id=v_request.target_user_id and role='super_admin'; end if;
  update private.staff_role_requests set status='approved',resolved_at=now() where id=p_request_id;
  perform private.log_staff_event(auth.uid(),'approved_'||v_request.action,v_request.target_user_id,v_request.reason,jsonb_build_object('request_id',p_request_id,'yes_votes',v_yes,'no_votes',v_no,'eligible_votes',v_eligible));
  v_result := 'approved';
 elsif v_no>v_eligible-v_threshold then
  update private.staff_role_requests set status='rejected',resolved_at=now() where id=p_request_id;
  perform private.log_staff_event(auth.uid(),'rejected_'||v_request.action,v_request.target_user_id,v_request.reason,jsonb_build_object('request_id',p_request_id,'yes_votes',v_yes,'no_votes',v_no,'eligible_votes',v_eligible));
  v_result := 'rejected';
 else
  perform private.log_staff_event(auth.uid(),'vote_'||v_request.action,v_request.target_user_id,v_request.reason,jsonb_build_object('request_id',p_request_id,'vote',p_approve,'yes_votes',v_yes,'no_votes',v_no,'eligible_votes',v_eligible));
  v_result := 'pending';
 end if;
 return v_result;
exception when unique_violation then raise exception 'คุณลงมติคำขอนี้ไปแล้ว';
end; $$;
create or replace function public.staff_manage_admin(p_target_user_id uuid,p_action text,p_permissions jsonb default '{}'::jsonb,p_reason text default '')
returns void language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_existing_role text;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'เฉพาะ Owner หรือ Super Admin เท่านั้น'; end if;
 if p_target_user_id is null or p_target_user_id=auth.uid() then raise exception 'บัญชีเป้าหมายไม่ถูกต้อง'; end if;
 if p_action not in ('add','remove','suspend','reactivate','permissions') then raise exception 'คำสั่งไม่ถูกต้อง'; end if;
 if jsonb_typeof(coalesce(p_permissions,'{}'::jsonb))<>'object' then raise exception 'รูปแบบสิทธิ์ไม่ถูกต้อง'; end if;
 select role into v_existing_role from private.staff_roles where user_id=p_target_user_id;
 if v_existing_role in ('owner','super_admin') then raise exception 'ไม่สามารถจัดการ Owner หรือ Super Admin ผ่านเมนู Admin'; end if;
 if p_action='add' then
  insert into private.staff_roles(user_id,role,status,permissions,created_by) values(p_target_user_id,'admin','active',coalesce(p_permissions,'{}'::jsonb),auth.uid())
  on conflict(user_id) do update set role='admin',status='active',permissions=excluded.permissions,updated_at=now();
 elsif p_action='remove' then delete from private.staff_roles where user_id=p_target_user_id and role='admin';
 elsif p_action='suspend' then update private.staff_roles set status='suspended',updated_at=now() where user_id=p_target_user_id and role='admin'; if not found then raise exception 'ไม่พบ Admin'; end if;
 elsif p_action='reactivate' then update private.staff_roles set status='active',updated_at=now() where user_id=p_target_user_id and role='admin'; if not found then raise exception 'ไม่พบ Admin'; end if;
 elsif p_action='permissions' then update private.staff_roles set permissions=coalesce(p_permissions,'{}'::jsonb),updated_at=now() where user_id=p_target_user_id and role='admin'; if not found then raise exception 'ไม่พบ Admin'; end if;
 end if;
 perform private.log_staff_event(auth.uid(),'admin_'||p_action,p_target_user_id,coalesce(p_reason,''),jsonb_build_object('permissions',coalesce(p_permissions,'{}'::jsonb)));
end; $$;
create or replace function public.staff_get_my_notifications()
returns table(id bigint,title text,message text,action text,created_at timestamptz,read_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if auth.uid() is null then raise exception 'กรุณาเข้าสู่ระบบ'; end if;
 return query select n.id,n.title,n.message,n.action,n.created_at,n.read_at from private.staff_notifications n where n.user_id=auth.uid() order by n.created_at desc limit 100;
end; $$;
create or replace function public.staff_mark_notification_read(p_notification_id bigint)
returns void language sql security definer set search_path=pg_catalog,public,private as $$
 update private.staff_notifications set read_at=now() where id=p_notification_id and user_id=auth.uid();
$$;
revoke all on function private.log_staff_event(uuid,text,uuid,text,jsonb) from public,anon,authenticated;
revoke all on function public.staff_get_console() from public,anon;
revoke all on function public.staff_get_role_requests() from public,anon;
revoke all on function public.staff_request_super_admin(uuid,text,text) from public,anon;
revoke all on function public.staff_vote_super_admin(uuid,boolean) from public,anon;
revoke all on function public.staff_manage_admin(uuid,text,jsonb,text) from public,anon;
revoke all on function public.staff_get_my_notifications() from public,anon;
revoke all on function public.staff_mark_notification_read(bigint) from public,anon;
grant execute on function public.staff_get_console() to authenticated;
grant execute on function public.staff_get_role_requests() to authenticated;
grant execute on function public.staff_request_super_admin(uuid,text,text) to authenticated;
grant execute on function public.staff_vote_super_admin(uuid,boolean) to authenticated;
grant execute on function public.staff_manage_admin(uuid,text,jsonb,text) to authenticated;
grant execute on function public.staff_get_my_notifications() to authenticated;
grant execute on function public.staff_mark_notification_read(bigint) to authenticated;
