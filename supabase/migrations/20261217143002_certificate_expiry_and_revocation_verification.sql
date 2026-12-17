alter table public.certificates
  add column if not exists revoked_at timestamptz,
  add column if not exists revocation_reason text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid='public.certificates'::regclass
      and conname='certificates_revocation_state_check'
  ) then
    alter table public.certificates
      add constraint certificates_revocation_state_check
      check (
        (revoked_at is null and revocation_reason is null)
        or
        (revoked_at is not null and length(trim(coalesce(revocation_reason,''))) >= 5)
      );
  end if;
end $$;

drop function if exists public.verify_certificate(text);
create function public.verify_certificate(p_certificate_no text)
returns table(
  certificate_number text,
  recipient_name text,
  subject_name text,
  exam_date timestamptz,
  score integer,
  total_questions integer,
  percentage numeric,
  passed boolean,
  expires_at timestamptz,
  certificate_status text,
  revoked_at timestamptz,
  revocation_reason text
)
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select c.certificate_no,
         c.recipient_name,
         s.name,
         c.issued_at,
         c.score,
         c.total_questions,
         c.percentage,
         true,
         c.issued_at + interval '6 years',
         case
           when c.revoked_at is not null then 'revoked'
           when now() >= c.issued_at + interval '6 years' then 'expired'
           else 'valid'
         end,
         c.revoked_at,
         c.revocation_reason
  from public.certificates c
  join public.certification_exam_attempts a on a.id=c.attempt_id
  join public.certification_exams e on e.id=a.exam_id
  join public.subjects s on s.id=e.subject_id
  where upper(c.certificate_no)=upper(trim(p_certificate_no))
  limit 1;
$$;
revoke all on function public.verify_certificate(text) from public;
grant execute on function public.verify_certificate(text) to anon, authenticated;

create or replace function public.staff_revoke_certificate(
  p_certificate_no text,
  p_reason text
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_actor uuid := auth.uid();
  v_target uuid;
  v_certificate_no text;
begin
  if v_actor is null or not exists (
    select 1 from private.staff_roles r
    where r.user_id=v_actor
      and r.role in ('owner','super_admin')
      and r.status='active'
  ) then
    raise exception 'เฉพาะ Owner หรือ Super Admin ที่ใช้งานอยู่เท่านั้น';
  end if;

  if length(trim(coalesce(p_reason,''))) < 5
     or length(trim(coalesce(p_reason,''))) > 500 then
    raise exception 'เหตุผลการเพิกถอนต้องมี 5 ถึง 500 ตัวอักษร';
  end if;

  update public.certificates c
  set revoked_at=now(), revocation_reason=trim(p_reason)
  where upper(c.certificate_no)=upper(trim(coalesce(p_certificate_no,'')))
    and c.revoked_at is null
  returning c.user_id,c.certificate_no into v_target,v_certificate_no;

  if not found then
    raise exception 'ไม่พบใบประกาศหรือใบประกาศถูกเพิกถอนไปแล้ว';
  end if;

  perform private.log_staff_event(
    v_actor,
    'certificate_revoked',
    v_target,
    trim(p_reason),
    jsonb_build_object('certificate_number',v_certificate_no)
  );
end;
$$;
revoke all on function public.staff_revoke_certificate(text,text) from public, anon, authenticated;
grant execute on function public.staff_revoke_certificate(text,text) to authenticated;
