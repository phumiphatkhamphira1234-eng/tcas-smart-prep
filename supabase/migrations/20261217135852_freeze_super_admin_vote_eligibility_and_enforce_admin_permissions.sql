-- Freeze the eligible voter set when a Super Admin proposal is created.
create table if not exists private.staff_role_request_eligibility (
 request_id uuid not null references private.staff_role_requests(id) on delete cascade,
 voter_id uuid not null references auth.users(id) on delete restrict,
 primary key(request_id,voter_id)
);
alter table private.staff_role_request_eligibility enable row level security;
revoke all on table private.staff_role_request_eligibility from anon,authenticated;

create or replace function public.staff_get_role_requests()
returns table(request_id uuid,action text,target_user_id uuid,target_name text,reason text,status text,
 requested_by uuid,requested_at timestamptz,yes_votes bigint,no_votes bigint,eligible_votes bigint)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ดูคำขอ'; end if;
 return query select q.id,q.action,q.target_user_id,
 coalesce(nullif(btrim(p.full_name),''),nullif(btrim(p.display_name),''),'ผู้ใช้')::text,
 q.reason,q.status,q.requested_by,q.created_at,
 (select count(*) from private.staff_role_votes v where v.request_id=q.id and v.approve),
 (select count(*) from private.staff_role_votes v where v.request_id=q.id and not v.approve),
 (select count(*) from private.staff_role_request_eligibility e where e.request_id=q.id)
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
 insert into private.staff_role_requests(action,target_user_id,reason,requested_by)
 values(p_action,p_target_user_id,trim(p_reason),auth.uid()) returning id into v_id;
 insert into private.staff_role_request_eligibility(request_id,voter_id)
 select v_id,r.user_id from private.staff_roles r
 where r.role in ('owner','super_admin') and r.status='active' and r.user_id<>p_target_user_id;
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
 if not exists(select 1 from private.staff_role_request_eligibility e where e.request_id=p_request_id and e.voter_id=auth.uid())
 then raise exception 'คุณไม่มีสิทธิ์ลงมติในคำขอนี้'; end if;
 select count(*) into v_eligible from private.staff_role_request_eligibility where request_id=p_request_id;
 if v_eligible<1 then raise exception 'ไม่มีผู้มีสิทธิ์ลงมติ'; end if;
 insert into private.staff_role_votes(request_id,voter_id,approve) values(p_request_id,auth.uid(),p_approve);
 select count(*) filter(where approve),count(*) filter(where not approve) into v_yes,v_no
 from private.staff_role_votes where request_id=p_request_id;
 v_threshold := (v_eligible/2)+1;
 if v_yes>=v_threshold then
  if v_request.action='add_super_admin' then
   insert into private.staff_roles(user_id,role,status,permissions,created_by)
   values(v_request.target_user_id,'super_admin','active','{}'::jsonb,auth.uid())
   on conflict(user_id) do update set role='super_admin',status='active',permissions='{}'::jsonb,updated_at=now();
  else delete from private.staff_roles where user_id=v_request.target_user_id and role='super_admin'; end if;
  update private.staff_role_requests set status='approved',resolved_at=now() where id=p_request_id;
  perform private.log_staff_event(auth.uid(),'approved_'||v_request.action,v_request.target_user_id,v_request.reason,
   jsonb_build_object('request_id',p_request_id,'yes_votes',v_yes,'no_votes',v_no,'eligible_votes',v_eligible));
  v_result := 'approved';
 elsif v_no>v_eligible-v_threshold then
  update private.staff_role_requests set status='rejected',resolved_at=now() where id=p_request_id;
  perform private.log_staff_event(auth.uid(),'rejected_'||v_request.action,v_request.target_user_id,v_request.reason,
   jsonb_build_object('request_id',p_request_id,'yes_votes',v_yes,'no_votes',v_no,'eligible_votes',v_eligible));
  v_result := 'rejected';
 else
  perform private.log_staff_event(auth.uid(),'vote_'||v_request.action,v_request.target_user_id,v_request.reason,
   jsonb_build_object('request_id',p_request_id,'vote',p_approve,'yes_votes',v_yes,'no_votes',v_no,'eligible_votes',v_eligible));
  v_result := 'pending';
 end if;
 return v_result;
exception when unique_violation then raise exception 'คุณลงมติคำขอนี้ไปแล้ว';
end; $$;

create or replace function public.admin_create_certification_exam(
 p_subject_id uuid,p_title text,p_description text,p_duration_minutes integer,p_question_count integer,p_passing_score numeric,
 p_difficulty text default null,p_issuer_name text default 'Smart SciPrep'
) returns uuid language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_id uuid; v_role text; v_permissions jsonb;
begin
 select r.role,r.permissions into v_role,v_permissions from private.staff_roles r where r.user_id=auth.uid() and r.status='active';
 if v_role is null or (v_role='admin' and coalesce(v_permissions->'manage_exams','false'::jsonb)<>'true'::jsonb)
 then raise exception 'ไม่มีสิทธิ์จัดการรายการสอบ'; end if;
 if length(trim(coalesce(p_title,'')))<3 then raise exception 'กรุณาระบุชื่อการสอบ'; end if;
 if p_duration_minutes<>90 then raise exception 'เวลาสอบต้องเป็น 90 นาที'; end if;
 if p_question_count<>30 then raise exception 'จำนวนข้อสอบต้องเป็น 30 ข้อ'; end if;
 if p_passing_score<>70 then raise exception 'เกณฑ์ผ่านต้องเป็น 70 เปอร์เซ็นต์'; end if;
 insert into public.certification_exams(subject_id,title,description,duration_minutes,question_count,passing_score,difficulty,issuer_name,status)
 values(p_subject_id,trim(p_title),p_description,90,30,70,p_difficulty,'Smart SciPrep','draft') returning id into v_id;
 return v_id;
end; $$;

create or replace function public.admin_create_question(
 p_subject_id uuid,p_question_text text,p_topic text,p_difficulty text,p_options jsonb,p_correct_option_order integer,p_explanation text
) returns uuid language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_question_id uuid; v_correct_option_id uuid; v_option_count integer; v_role text; v_permissions jsonb;
begin
 select r.role,r.permissions into v_role,v_permissions from private.staff_roles r where r.user_id=auth.uid() and r.status='active';
 if v_role is null or (v_role='admin' and coalesce(v_permissions->'manage_questions','false'::jsonb)<>'true'::jsonb)
 then raise exception 'ไม่มีสิทธิ์จัดการคลังข้อสอบ'; end if;
 if length(trim(coalesce(p_question_text,'')))<5 then raise exception 'เนื้อหาข้อสอบสั้นเกินไป'; end if;
 if jsonb_typeof(p_options)<>'array' then raise exception 'ตัวเลือกต้องเป็นรายการ'; end if;
 select count(*) into v_option_count from jsonb_array_elements_text(p_options);
 if v_option_count<2 or v_option_count>8 then raise exception 'ต้องมีตัวเลือก 2 ถึง 8 ข้อ'; end if;
 if p_correct_option_order<1 or p_correct_option_order>v_option_count then raise exception 'ลำดับเฉลยไม่ถูกต้อง'; end if;
 insert into public.questions(subject_id,question_text,topic,difficulty,status)
 values(p_subject_id,trim(p_question_text),p_topic,p_difficulty,'published') returning id into v_question_id;
 with inserted as (
  insert into public.question_options(question_id,option_text,option_order)
  select v_question_id,value,ordinality::integer from jsonb_array_elements_text(p_options) with ordinality
  returning id,option_order
 ) select id into v_correct_option_id from inserted where option_order=p_correct_option_order;
 insert into private.question_answer_keys(question_id,correct_option_id,explanation)
 values(v_question_id,v_correct_option_id,p_explanation);
 return v_question_id;
end; $$;

create or replace function public.admin_publish_certification_exam(p_exam_id uuid)
returns void language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_exam public.certification_exams%rowtype; v_count integer; v_role text; v_permissions jsonb;
begin
 select r.role,r.permissions into v_role,v_permissions from private.staff_roles r where r.user_id=auth.uid() and r.status='active';
 if v_role is null or (v_role='admin' and coalesce(v_permissions->'manage_exams','false'::jsonb)<>'true'::jsonb)
 then raise exception 'ไม่มีสิทธิ์จัดการรายการสอบ'; end if;
 select * into v_exam from public.certification_exams where id=p_exam_id for update;
 if not found then raise exception 'ไม่พบรายการสอบ'; end if;
 select count(*)::integer into v_count from (
  select q.id from public.questions q join public.question_options o on o.question_id=q.id
  join private.question_answer_keys k on k.question_id=q.id
  where q.subject_id=v_exam.subject_id and q.status='published'
    and (v_exam.difficulty is null or q.difficulty=v_exam.difficulty)
  group by q.id having count(o.id)>=2
 ) eligible;
 if coalesce(v_count,0)<v_exam.question_count then raise exception 'จำนวนข้อสอบที่มีตัวเลือกและเฉลยยังไม่เพียงพอ'; end if;
 update public.certification_exams set status='published',updated_at=now() where id=p_exam_id;
end; $$;
