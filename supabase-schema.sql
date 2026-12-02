-- Coaching: schema ראשוני ל-Supabase
-- להריץ ב-Supabase Dashboard > SQL Editor.
-- לפני שימוש אמיתי: בדוק מדיניות גישה, גודל קבצים וגיבויים.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  role text not null default 'trainee' check (role in ('trainee','coach')),
  created_at timestamptz not null default now()
);

create table if not exists public.coach_invites (
  id uuid primary key default gen_random_uuid(),
  code_hash text unique not null,
  used_by uuid references auth.users(id),
  used_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.coach_trainees (
  id uuid primary key default gen_random_uuid(),
  coach_id uuid not null references public.profiles(id) on delete cascade,
  trainee_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'active' check (status in ('active','paused')),
  created_at timestamptz not null default now(),
  unique(coach_id, trainee_id),
  check (coach_id <> trainee_id)
);

create table if not exists public.training_videos (
  id uuid primary key default gen_random_uuid(),
  trainee_id uuid not null references public.profiles(id) on delete cascade,
  coach_id uuid not null references public.profiles(id) on delete cascade,
  storage_path text not null unique,
  note text not null default '',
  status text not null default 'new' check (status in ('new','reviewed')),
  created_at timestamptz not null default now()
);

create table if not exists public.video_feedback (
  id uuid primary key default gen_random_uuid(),
  video_id uuid not null references public.training_videos(id) on delete cascade,
  coach_id uuid not null references public.profiles(id) on delete cascade,
  content text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.training_plans (
  id uuid primary key default gen_random_uuid(),
  coach_id uuid not null references public.profiles(id) on delete cascade,
  trainee_id uuid not null references public.profiles(id) on delete cascade,
  title text not null default 'תוכנית אימונים',
  duration_days int not null check (duration_days in (7,14)),
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.training_plan_days (
  id uuid primary key default gen_random_uuid(),
  plan_id uuid not null references public.training_plans(id) on delete cascade,
  day_index int not null check (day_index between 0 and 13),
  training_type text not null default 'מנוחה',
  intensity text not null default 'בינוני',
  notes text not null default '',
  unique(plan_id,day_index)
);

-- יצירת פרופיל אוטומטית לכל משתמש חדש. התפקיד תמיד trainee כברירת מחדל.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles(id, display_name, role)
  values (new.id, coalesce(new.raw_user_meta_data->>'display_name',''), 'trainee')
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_coaching on auth.users;
create trigger on_auth_user_created_coaching
after insert on auth.users for each row execute procedure public.handle_new_user();

-- בדיקת קשרים לשימוש במדיניות RLS.
create or replace function public.is_linked_coach(p_coach uuid, p_trainee uuid)
returns boolean language sql stable security definer set search_path = public
as $$ select exists(select 1 from public.coach_trainees where coach_id=p_coach and trainee_id=p_trainee and status='active'); $$;

-- קוד הזמנה נשמר כ-SHA-256 בלבד. מנהל יוצר קוד באמצעות ההוראה ב-README.
create or replace function public.activate_coach(invite_code text)
returns void language plpgsql security definer set search_path = public, extensions
as $$
declare v_hash text;
begin
  if auth.uid() is null then raise exception 'יש להתחבר תחילה'; end if;
  if length(coalesce(invite_code,'')) < 6 then raise exception 'קוד הזמנה לא תקין'; end if;
  v_hash := encode(extensions.digest(invite_code, 'sha256'), 'hex');
  update public.coach_invites set used_by=auth.uid(), used_at=now()
  where code_hash=v_hash and used_by is null;
  if not found then raise exception 'קוד הזמנה שגוי או שכבר נוצל'; end if;
  update public.profiles set role='coach' where id=auth.uid();
end;
$$;

alter table public.profiles enable row level security;
alter table public.coach_invites enable row level security;
alter table public.coach_trainees enable row level security;
alter table public.training_videos enable row level security;
alter table public.video_feedback enable row level security;
alter table public.training_plans enable row level security;
alter table public.training_plan_days enable row level security;

-- פרופילים: משתמשים מחוברים יכולים לראות שמות ותפקידים לצורך בחירת מאמן.
drop policy if exists "profiles read authenticated" on public.profiles;
create policy "profiles read authenticated" on public.profiles for select to authenticated using (true);
-- אין מדיניות UPDATE לפרופילים בגרסה זו: כך משתמש לא יכול לשנות לעצמו role.
-- שינוי role מתבצע רק דרך activate_coach() לאחר בדיקת קוד הזמנה.

-- אין גישה ישירה לקודי הזמנה; רק פונקציית activate_coach יכולה להשתמש בהם.
revoke all on public.coach_invites from anon, authenticated;

drop policy if exists "trainee create own coach link" on public.coach_trainees;
create policy "trainee create own coach link" on public.coach_trainees for insert to authenticated
with check (trainee_id=auth.uid() and exists(select 1 from public.profiles c where c.id=coach_id and c.role='coach'));
drop policy if exists "participants read links" on public.coach_trainees;
create policy "participants read links" on public.coach_trainees for select to authenticated
using (coach_id=auth.uid() or trainee_id=auth.uid());

drop policy if exists "trainee upload video record" on public.training_videos;
create policy "trainee upload video record" on public.training_videos for insert to authenticated
with check (trainee_id=auth.uid() and public.is_linked_coach(coach_id,trainee_id));
drop policy if exists "participants read videos" on public.training_videos;
create policy "participants read videos" on public.training_videos for select to authenticated
using (trainee_id=auth.uid() or coach_id=auth.uid());
drop policy if exists "coach update video status" on public.training_videos;
create policy "coach update video status" on public.training_videos for update to authenticated
using (coach_id=auth.uid()) with check (coach_id=auth.uid());

drop policy if exists "coach write feedback" on public.video_feedback;
create policy "coach write feedback" on public.video_feedback for insert to authenticated
with check (coach_id=auth.uid() and exists(select 1 from public.training_videos v where v.id=video_id and v.coach_id=auth.uid()));
drop policy if exists "participants read feedback" on public.video_feedback;
create policy "participants read feedback" on public.video_feedback for select to authenticated
using (coach_id=auth.uid() or exists(select 1 from public.training_videos v where v.id=video_id and v.trainee_id=auth.uid()));

drop policy if exists "coach create plans" on public.training_plans;
create policy "coach create plans" on public.training_plans for insert to authenticated
with check (coach_id=auth.uid() and exists(select 1 from public.coach_trainees ct where ct.coach_id=auth.uid() and ct.trainee_id=training_plans.trainee_id and ct.status='active'));
drop policy if exists "participants read plans" on public.training_plans;
create policy "participants read plans" on public.training_plans for select to authenticated
using (coach_id=auth.uid() or trainee_id=auth.uid());
drop policy if exists "coach update plans" on public.training_plans;
create policy "coach update plans" on public.training_plans for update to authenticated
using (coach_id=auth.uid()) with check (coach_id=auth.uid());

drop policy if exists "participants read plan days" on public.training_plan_days;
create policy "participants read plan days" on public.training_plan_days for select to authenticated
using (exists(select 1 from public.training_plans p where p.id=plan_id and (p.coach_id=auth.uid() or p.trainee_id=auth.uid())));
drop policy if exists "coach create plan days" on public.training_plan_days;
create policy "coach create plan days" on public.training_plan_days for insert to authenticated
with check (exists(select 1 from public.training_plans p where p.id=plan_id and p.coach_id=auth.uid()));

-- Bucket פרטי לסרטונים.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values ('training-videos','training-videos',false,104857600,array['video/mp4','video/quicktime','video/webm','video/x-m4v'])
on conflict (id) do update set public=false, file_size_limit=104857600;

drop policy if exists "trainee upload own video files" on storage.objects;
create policy "trainee upload own video files" on storage.objects for insert to authenticated
with check (bucket_id='training-videos' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "participants read video files" on storage.objects;
create policy "participants read video files" on storage.objects for select to authenticated
using (bucket_id='training-videos' and (
  (storage.foldername(name))[1]=auth.uid()::text or
  exists(select 1 from public.training_videos v where v.storage_path=name and v.coach_id=auth.uid())
));
