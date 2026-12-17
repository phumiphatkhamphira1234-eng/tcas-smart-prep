create or replace function public.staff_vote_super_admin(p_request_id uuid,p_approve boolean)
returns text language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_request private.staff_role_requests%rowtype; v_eligible integer; v_yes integer; v_no integer; v_threshold integer; v_result text;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'เฉพาะ Owner หรือ Super Admin เท่านั้น'; end if;
 select * into v_request from private.staff_role_requests where id=p_request_id for update;
 if not found or v_request.status<>'pending' then raise exception 'ไม่พบคำขอที่รอการลงมติ'; end if;
 if not exists(select 1 from private.staff_role_request_eligibility e where e.request_id=p_request_id and e.voter_id=auth.uid())
 then raise exception 'คุณไม่มีสิทธิ์ลงมติในคำขอนี้'; end if;
 if v_request.action='add_super_admin' and exists(select 1 from private.staff_roles where user_id=v_request.target_user_id and role in ('owner','super_admin'))
 then raise exception 'บทบาทของบัญชีเป้าหมายเปลี่ยนไปแล้ว กรุณาสร้างคำขอใหม่'; end if;
 if v_request.action='remove_super_admin' and not exists(select 1 from private.staff_roles where user_id=v_request.target_user_id and role='super_admin' and status='active')
 then raise exception 'บัญชีเป้าหมายไม่ได้เป็น Super Admin ที่ใช้งานอยู่แล้ว'; end if;
 select count(*) into v_eligible from private.staff_role_request_eligibility where request_id=p_request_id;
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
 if length(trim(coalesce(p_reason,'')))<5 then raise exception 'กรุณาระบุเหตุผลอย่างน้อย 5 ตัวอักษร'; end if;
 if jsonb_typeof(coalesce(p_permissions,'{}'::jsonb))<>'object' then raise exception 'รูปแบบสิทธิ์ไม่ถูกต้อง'; end if;
 select role into v_existing_role from private.staff_roles where user_id=p_target_user_id;
 if v_existing_role in ('owner','super_admin') then raise exception 'ไม่สามารถจัดการ Owner หรือ Super Admin ผ่านเมนู Admin'; end if;
 if p_action='add' then
  insert into private.staff_roles(user_id,role,status,permissions,created_by) values(p_target_user_id,'admin','active',coalesce(p_permissions,'{}'::jsonb),auth.uid())
  on conflict(user_id) do update set role='admin',status='active',permissions=excluded.permissions,updated_at=now();
 elsif p_action='remove' then
  delete from private.staff_roles where user_id=p_target_user_id and role='admin';
  if not found then raise exception 'ไม่พบ Admin'; end if;
 elsif p_action='suspend' then
  update private.staff_roles set status='suspended',updated_at=now() where user_id=p_target_user_id and role='admin';
  if not found then raise exception 'ไม่พบ Admin'; end if;
 elsif p_action='reactivate' then
  update private.staff_roles set status='active',updated_at=now() where user_id=p_target_user_id and role='admin';
  if not found then raise exception 'ไม่พบ Admin'; end if;
 elsif p_action='permissions' then
  update private.staff_roles set permissions=coalesce(p_permissions,'{}'::jsonb),updated_at=now() where user_id=p_target_user_id and role='admin';
  if not found then raise exception 'ไม่พบ Admin'; end if;
 end if;
 perform private.log_staff_event(auth.uid(),'admin_'||p_action,p_target_user_id,trim(p_reason),jsonb_build_object('permissions',coalesce(p_permissions,'{}'::jsonb)));
end; $$;

create or replace function public.staff_get_audit_log()
returns table(id bigint,actor_name text,action text,target_user_id uuid,target_name text,details jsonb,created_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ดูประวัติการตรวจสอบ'; end if;
 return query
 select a.id,coalesce(nullif(btrim(ap.full_name),''),nullif(btrim(ap.display_name),''),'ระบบ')::text,
 a.action,a.target_user_id,coalesce(nullif(btrim(tp.full_name),''),nullif(btrim(tp.display_name),''),'ผู้ใช้')::text,a.details,a.created_at
 from private.staff_audit_log a left join public.profiles ap on ap.id=a.actor_id
 left join public.profiles tp on tp.id=a.target_user_id
 order by a.created_at desc limit 200;
end; $$;
revoke all on function public.staff_get_audit_log() from public,anon;
grant execute on function public.staff_get_audit_log() to authenticated;
