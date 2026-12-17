create or replace function public.staff_get_my_role()
returns table(role text,status text,permissions jsonb)
language sql security definer set search_path=pg_catalog,public,private as $$
 select coalesce(r.role,'member'),coalesce(r.status,'not_staff'),coalesce(r.permissions,'{}'::jsonb)
 from (select auth.uid() as uid) a left join private.staff_roles r on r.user_id=a.uid;
$$;
create or replace function public.staff_list_accounts()
returns table(user_id uuid,display_name text,role text,status text,permissions jsonb)
language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ดูรายชื่อบัญชี'; end if;
 return query select u.id,coalesce(nullif(btrim(p.full_name),''),nullif(btrim(p.display_name),''),'ผู้ใช้')::text,
 coalesce(r.role,'member')::text,coalesce(r.status,'not_staff')::text,coalesce(r.permissions,'{}'::jsonb)
 from auth.users u left join public.profiles p on p.id=u.id left join private.staff_roles r on r.user_id=u.id
 order by case r.role when 'owner' then 1 when 'super_admin' then 2 when 'admin' then 3 else 4 end,
 coalesce(nullif(btrim(p.full_name),''),nullif(btrim(p.display_name),''),'ผู้ใช้');
end; $$;
create or replace function private.bootstrap_first_owner(p_owner_user_id uuid)
returns void language plpgsql security definer set search_path=pg_catalog,public,private as $$
begin
 if exists(select 1 from private.staff_roles) then raise exception 'ระบบมีการกำหนดบทบาทแล้ว ไม่สามารถเริ่มต้น Owner ซ้ำได้'; end if;
 if not exists(select 1 from auth.users where id=p_owner_user_id) then raise exception 'ไม่พบบัญชีผู้ใช้'; end if;
 insert into private.staff_roles(user_id,role,status,permissions) values(p_owner_user_id,'owner','active','{}'::jsonb);
 insert into private.staff_audit_log(actor_id,action,target_user_id,details)
 values(p_owner_user_id,'bootstrap_first_owner',p_owner_user_id,'{"method":"trusted_service_role"}'::jsonb);
end; $$;
revoke all on function private.bootstrap_first_owner(uuid) from public,anon,authenticated;
grant usage on schema private to service_role;
grant execute on function private.bootstrap_first_owner(uuid) to service_role;
revoke all on function public.staff_get_my_role() from public,anon;
revoke all on function public.staff_list_accounts() from public,anon;
grant execute on function public.staff_get_my_role() to authenticated;
grant execute on function public.staff_list_accounts() to authenticated;

create or replace function public.admin_create_certification_exam(
 p_subject_id uuid,p_title text,p_description text,p_duration_minutes integer,p_question_count integer,p_passing_score numeric,
 p_difficulty text default null,p_issuer_name text default 'Smart SciPrep'
) returns uuid language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_id uuid;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin','admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ'; end if;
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
declare v_question_id uuid; v_correct_option_id uuid; v_option_count integer;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin','admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ'; end if;
 if length(trim(coalesce(p_question_text,'')))<5 then raise exception 'เนื้อหาข้อสอบสั้นเกินไป'; end if;
 if jsonb_typeof(p_options)<>'array' then raise exception 'ตัวเลือกต้องเป็นรายการ'; end if;
 select count(*) into v_option_count from jsonb_array_elements_text(p_options);
 if v_option_count<2 or v_option_count>8 then raise exception 'ต้องมีตัวเลือก 2 ถึง 8 ข้อ'; end if;
 if p_correct_option_order<1 or p_correct_option_order>v_option_count then raise exception 'ลำดับเฉลยไม่ถูกต้อง'; end if;
 insert into public.questions(subject_id,question_text,topic,difficulty,status) values(p_subject_id,trim(p_question_text),p_topic,p_difficulty,'published') returning id into v_question_id;
 with inserted as (
  insert into public.question_options(question_id,option_text,option_order)
  select v_question_id,value,ordinality::integer from jsonb_array_elements_text(p_options) with ordinality returning id,option_order
 ) select id into v_correct_option_id from inserted where option_order=p_correct_option_order;
 insert into private.question_answer_keys(question_id,correct_option_id,explanation) values(v_question_id,v_correct_option_id,p_explanation);
 return v_question_id;
end; $$;
create or replace function public.admin_publish_certification_exam(p_exam_id uuid)
returns void language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_exam public.certification_exams%rowtype; v_count integer;
begin
 if auth.uid() is null or not exists(select 1 from private.staff_roles r where r.user_id=auth.uid() and r.role in ('owner','super_admin','admin') and r.status='active')
 then raise exception 'ไม่มีสิทธิ์ผู้ดูแลระบบ'; end if;
 select * into v_exam from public.certification_exams where id=p_exam_id for update;
 if not found then raise exception 'ไม่พบรายการสอบ'; end if;
 select count(*)::integer into v_count from (
  select q.id from public.questions q join public.question_options o on o.question_id=q.id
  join private.question_answer_keys k on k.question_id=q.id
  where q.subject_id=v_exam.subject_id and q.status='published' and (v_exam.difficulty is null or q.difficulty=v_exam.difficulty)
  group by q.id having count(o.id)>=2
 ) eligible;
 if coalesce(v_count,0)<v_exam.question_count then raise exception 'จำนวนข้อสอบที่มีตัวเลือกและเฉลยยังไม่เพียงพอ'; end if;
 update public.certification_exams set status='published',updated_at=now() where id=p_exam_id;
end; $$;
