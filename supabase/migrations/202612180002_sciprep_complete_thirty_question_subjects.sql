with seed(subject_code,topic,question_text,options,correct_order,explanation) as (values
('chemistry','ปริมาณสาร','สารประกอบ H2O หนึ่งโมเลกุลประกอบด้วยอะตอมทั้งหมดกี่อะตอม',array['1','2','3','4']::text[],3,'น้ำหนึ่งโมเลกุลประกอบด้วยไฮโดรเจน 2 อะตอมและออกซิเจน 1 อะตอม รวม 3 อะตอม'),
('biology','พันธุกรรม','RNA ใช้เบสไนโตรเจนชนิดใดแทนไทมีนใน DNA',array['อะดีนีน','ยูราซิล','ไซโทซีน','กวานีน']::text[],2,'RNA ใช้ยูราซิล (U) แทนไทมีน (T) ที่พบใน DNA')
), ins as (
 insert into public.questions(subject_id,question_text,topic,difficulty,is_ai_generated,status)
 select s.id,d.question_text,d.topic,'medium',true,'published'
 from seed d join public.subjects s on s.code=d.subject_code
 returning id,question_text
), opts as (
 insert into public.question_options(question_id,option_text,option_order)
 select i.id,o.option_text,o.ord::integer
 from ins i join seed d on d.question_text=i.question_text
 cross join lateral unnest(d.options) with ordinality o(option_text,ord)
 returning id,question_id,option_order
)
insert into private.question_answer_keys(question_id,correct_option_id,explanation)
select i.id,o.id,d.explanation from ins i join seed d on d.question_text=i.question_text
join opts o on o.question_id=i.id and o.option_order=d.correct_order;