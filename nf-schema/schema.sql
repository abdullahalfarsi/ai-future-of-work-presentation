-- =====================================================================
--  متجر نتفليكس — مخطط قاعدة البيانات (Supabase / PostgreSQL)
--  التنفيذ: Supabase ← SQL Editor ← الصق هذا الملف كاملاً ← Run
--  آمن لإعادة التشغيل (idempotent) ولا يمس أي جداول لمشاريع أخرى (مثل WLWL)
--  كل الجداول مسبوقة بـ nf_ وكل الوصول إليها عبر دوال RPC مقفلة:
--  الجداول نفسها مغلقة بـ RLS بدون أي صلاحيات عامة، والدوال تعمل
--  بصلاحية المالك (SECURITY DEFINER) وتتحقق من الجلسة/المالك بنفسها.
--  المصادقة: رقم هاتف + رمز سري (PIN) يختاره الزبون — بدون أي خدمة SMS.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- الجداول
-- ---------------------------------------------------------------------
create table if not exists public.nf_settings (
  id             int primary key check (id = 1),
  price_baisa    int  not null default 500,          -- سعر الحساب الواحد بالبيسة
  transfer_phone text not null default '95058571',   -- رقم التحويل المعروض للزبائن
  owner_phone    text not null default '96895058571',-- رقم المالك (مطبع: 968 + الرقم)
  updated_at     timestamptz not null default now()
);

create table if not exists public.nf_customers (
  id            uuid primary key default gen_random_uuid(),
  name          text not null,
  phone         text not null unique,                -- مطبع: 968XXXXXXXX
  pin_hash      text not null,                       -- bcrypt عبر pgcrypto
  failed_logins int  not null default 0,
  locked_until  timestamptz,
  created_at    timestamptz not null default now()
);

create table if not exists public.nf_sessions (
  id          uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.nf_customers(id) on delete cascade,
  token_hash  text not null unique,                  -- sha256 لرمز الجلسة
  expires_at  timestamptz not null,
  created_at  timestamptz not null default now()
);
create index if not exists nf_sessions_customer_idx on public.nf_sessions(customer_id);

create table if not exists public.nf_orders (
  id            bigint generated always as identity primary key,
  customer_id   uuid not null references public.nf_customers(id) on delete cascade,
  customer_name text not null,
  phone         text not null,
  quantity      int  not null check (quantity >= 1 and quantity <= 50),
  total_baisa   int  not null,
  receipt_url   text,                                -- رابط الإيصال في Storage
  receipt_name  text,
  status        text not null default 'pending'      -- pending | delivered | cancelled
                check (status in ('pending','delivered','cancelled')),
  created_at    timestamptz not null default now()
);
create index if not exists nf_orders_customer_idx on public.nf_orders(customer_id, created_at desc);

create table if not exists public.nf_reports (
  id          bigint generated always as identity primary key,
  customer_id uuid references public.nf_customers(id) on delete set null,
  name        text not null,
  phone       text not null,
  subject     text not null,
  message     text not null,
  status      text not null default 'pending'        -- pending | resolved
              check (status in ('pending','resolved')),
  created_at  timestamptz not null default now()
);
create index if not exists nf_reports_customer_idx on public.nf_reports(customer_id, created_at desc);

insert into public.nf_settings (id) values (1) on conflict (id) do nothing;

-- ---------------------------------------------------------------------
-- إغلاق الجداول: RLS مفعّل وبدون أي policy عامة.
-- الوصول الوحيد عبر الدوال بالأسفل (SECURITY DEFINER).
-- ---------------------------------------------------------------------
alter table public.nf_settings  enable row level security;
alter table public.nf_customers enable row level security;
alter table public.nf_sessions  enable row level security;
alter table public.nf_orders    enable row level security;
alter table public.nf_reports   enable row level security;

-- ---------------------------------------------------------------------
-- حاوية الإيصالات في Storage: رفع للجميع (بأسماء عشوائية) وقراءة عامة بالرابط
-- ---------------------------------------------------------------------
insert into storage.buckets (id, name, public)
values ('nf-receipts', 'nf-receipts', true)
on conflict (id) do nothing;

drop policy if exists "nf receipts insert" on storage.objects;
create policy "nf receipts insert" on storage.objects
  for insert to public with check (bucket_id = 'nf-receipts');

drop policy if exists "nf receipts read" on storage.objects;
create policy "nf receipts read" on storage.objects
  for select to public using (bucket_id = 'nf-receipts');

-- ---------------------------------------------------------------------
-- دوال مساعدة داخلية
-- ---------------------------------------------------------------------
create or replace function public.nf_hash_token(p_token text)
returns text language sql immutable as
$$ select encode(digest(p_token, 'sha256'), 'hex') $$;

create or replace function public.nf_session_customer(p_token text)
returns public.nf_customers
language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers;
begin
  if p_token is null or length(p_token) < 20 then return null; end if;
  select c.* into v_customer
  from public.nf_sessions s
  join public.nf_customers c on c.id = s.customer_id
  where s.token_hash = public.nf_hash_token(p_token)
    and s.expires_at > now();
  return v_customer;
end $$;

create or replace function public.nf_new_session(p_customer_id uuid)
returns text
language plpgsql security definer set search_path = public as $$
declare v_token text;
begin
  v_token := encode(gen_random_bytes(32), 'hex');
  delete from public.nf_sessions where customer_id = p_customer_id and expires_at < now();
  insert into public.nf_sessions (customer_id, token_hash, expires_at)
  values (p_customer_id, public.nf_hash_token(v_token), now() + interval '30 days');
  return v_token;
end $$;

create or replace function public.nf_is_owner(p_customer public.nf_customers)
returns boolean language sql stable as
$$ select p_customer.phone = (select owner_phone from public.nf_settings where id = 1) $$;

-- ---------------------------------------------------------------------
-- الإعدادات العامة (السعر + رقم التحويل — تظهر للجميع في صفحة المتجر)
-- ---------------------------------------------------------------------
create or replace function public.nf_get_settings()
returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'price_baisa', price_baisa,
    'transfer_phone', transfer_phone
  ) from public.nf_settings where id = 1;
$$;

-- ---------------------------------------------------------------------
-- التسجيل: الاسم + رقم الهاتف + رمز سري يختاره الزبون (٦ خانات فأكثر)
-- ---------------------------------------------------------------------
create or replace function public.nf_register_customer(p_name text, p_phone text, p_pin text)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_token text;
begin
  if coalesce(trim(p_name), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'اكتب اسمك');
  end if;
  if p_phone is null or p_phone !~ '^968[0-9]{8}$' then
    return jsonb_build_object('ok', false, 'error', 'رقم الهاتف غير صحيح');
  end if;
  if p_pin is null or p_pin !~ '^[0-9]{6,}$' then
    return jsonb_build_object('ok', false, 'error', 'الرمز السري لازم يكون ٦ أرقام على الأقل');
  end if;
  if exists (select 1 from public.nf_customers where phone = p_phone) then
    return jsonb_build_object('ok', false, 'error', 'هذا الرقم مسجل من قبل — سجّل دخولك برمزك السري');
  end if;

  insert into public.nf_customers (name, phone, pin_hash)
  values (trim(p_name), p_phone, crypt(p_pin, gen_salt('bf', 10)))
  returning * into v_customer;

  v_token := public.nf_new_session(v_customer.id);
  return jsonb_build_object('ok', true, 'token', v_token,
    'customer', jsonb_build_object('id', v_customer.id, 'name', v_customer.name,
      'phone', v_customer.phone, 'is_owner', public.nf_is_owner(v_customer)));
end $$;

-- ---------------------------------------------------------------------
-- تسجيل الدخول: رقم الهاتف + الرمز السري، مع قفل مؤقت بعد ٥ محاولات فاشلة
-- ---------------------------------------------------------------------
create or replace function public.nf_login(p_phone text, p_pin text)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_token text; v_lock interval;
begin
  select * into v_customer from public.nf_customers where phone = p_phone;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'الرقم أو الرمز السري غير صحيح');
  end if;

  if v_customer.locked_until is not null and v_customer.locked_until > now() then
    return jsonb_build_object('ok', false,
      'error', 'توقّفت محاولات الدخول لهذا الرقم مؤقتاً — حاول مرة أخرى بعد قليل');
  end if;

  if v_customer.pin_hash <> crypt(coalesce(p_pin, ''), v_customer.pin_hash) then
    v_lock := case
      when v_customer.failed_logins + 1 >= 10 then interval '60 minutes'
      when v_customer.failed_logins + 1 >= 5  then interval '15 minutes'
      else interval '0 minutes' end;
    update public.nf_customers
       set failed_logins = failed_logins + 1,
           locked_until = case when v_lock > interval '0' then now() + v_lock else locked_until end
     where id = v_customer.id;
    return jsonb_build_object('ok', false, 'error', 'الرقم أو الرمز السري غير صحيح');
  end if;

  update public.nf_customers set failed_logins = 0, locked_until = null where id = v_customer.id;
  v_token := public.nf_new_session(v_customer.id);
  return jsonb_build_object('ok', true, 'token', v_token,
    'customer', jsonb_build_object('id', v_customer.id, 'name', v_customer.name,
      'phone', v_customer.phone, 'is_owner', public.nf_is_owner(v_customer)));
end $$;

create or replace function public.nf_logout(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  delete from public.nf_sessions where token_hash = public.nf_hash_token(coalesce(p_token, ''));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nf_me(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true,
    'customer', jsonb_build_object('id', v_customer.id, 'name', v_customer.name,
      'phone', v_customer.phone, 'is_owner', public.nf_is_owner(v_customer),
      'created_at', v_customer.created_at));
end $$;

-- ---------------------------------------------------------------------
-- الطلبات
-- ---------------------------------------------------------------------
create or replace function public.nf_create_order(
  p_token text, p_quantity int, p_receipt_url text, p_receipt_name text)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_price int; v_order public.nf_orders;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null then
    return jsonb_build_object('ok', false, 'error', 'سجّل دخولك أولاً');
  end if;
  if p_quantity is null or p_quantity < 1 or p_quantity > 50 then
    return jsonb_build_object('ok', false, 'error', 'عدد الحسابات غير صحيح');
  end if;
  if coalesce(p_receipt_url, '') = '' then
    return jsonb_build_object('ok', false, 'error', 'ارفع إيصال التحويل أولاً');
  end if;
  select price_baisa into v_price from public.nf_settings where id = 1;

  insert into public.nf_orders (customer_id, customer_name, phone, quantity,
                                total_baisa, receipt_url, receipt_name)
  values (v_customer.id, v_customer.name, v_customer.phone, p_quantity,
          v_price * p_quantity, p_receipt_url, p_receipt_name)
  returning * into v_order;

  return jsonb_build_object('ok', true, 'order', jsonb_build_object(
    'id', v_order.id, 'quantity', v_order.quantity,
    'total_baisa', v_order.total_baisa, 'status', v_order.status,
    'created_at', v_order.created_at));
end $$;

create or replace function public.nf_my_orders(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_orders jsonb;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null then return jsonb_build_object('ok', false); end if;
  select coalesce(jsonb_agg(jsonb_build_object(
      'id', o.id, 'quantity', o.quantity, 'total_baisa', o.total_baisa,
      'status', o.status, 'receipt_url', o.receipt_url, 'created_at', o.created_at
    ) order by o.created_at desc), '[]'::jsonb)
    into v_orders
    from public.nf_orders o where o.customer_id = v_customer.id;
  return jsonb_build_object('ok', true, 'orders', v_orders);
end $$;

-- ---------------------------------------------------------------------
-- البلاغات
-- ---------------------------------------------------------------------
create or replace function public.nf_submit_report(p_token text, p_subject text, p_message text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_report public.nf_reports;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null then
    return jsonb_build_object('ok', false, 'error', 'سجّل دخولك أولاً');
  end if;
  if coalesce(trim(p_subject), '') = '' or coalesce(trim(p_message), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'اكتب عنوان البلاغ وتفاصيله');
  end if;
  insert into public.nf_reports (customer_id, name, phone, subject, message)
  values (v_customer.id, v_customer.name, v_customer.phone, trim(p_subject), trim(p_message))
  returning * into v_report;
  return jsonb_build_object('ok', true, 'report', jsonb_build_object(
    'id', v_report.id, 'subject', v_report.subject, 'status', v_report.status,
    'created_at', v_report.created_at));
end $$;

create or replace function public.nf_my_reports(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_reports jsonb;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null then return jsonb_build_object('ok', false); end if;
  select coalesce(jsonb_agg(jsonb_build_object(
      'id', r.id, 'subject', r.subject, 'message', r.message,
      'status', r.status, 'created_at', r.created_at
    ) order by r.created_at desc), '[]'::jsonb)
    into v_reports
    from public.nf_reports r where r.customer_id = v_customer.id;
  return jsonb_build_object('ok', true, 'reports', v_reports);
end $$;

-- ---------------------------------------------------------------------
-- لوحة المالك (تتحقق أن جلسة الطالب هي جلسة المالك نفسه)
-- ---------------------------------------------------------------------
create or replace function public.nf_admin_orders(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_orders jsonb;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null or not public.nf_is_owner(v_customer) then
    return jsonb_build_object('ok', false, 'error', 'هذه اللوحة لصاحب المتجر فقط');
  end if;
  select coalesce(jsonb_agg(jsonb_build_object(
      'id', o.id, 'customer_name', o.customer_name, 'phone', o.phone,
      'quantity', o.quantity, 'total_baisa', o.total_baisa, 'status', o.status,
      'receipt_url', o.receipt_url, 'receipt_name', o.receipt_name,
      'created_at', o.created_at
    ) order by o.created_at desc), '[]'::jsonb)
    into v_orders from public.nf_orders o;
  return jsonb_build_object('ok', true, 'orders', v_orders);
end $$;

create or replace function public.nf_admin_set_order_status(p_token text, p_order_id bigint, p_status text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null or not public.nf_is_owner(v_customer) then
    return jsonb_build_object('ok', false, 'error', 'هذه اللوحة لصاحب المتجر فقط');
  end if;
  if p_status not in ('pending','delivered','cancelled') then
    return jsonb_build_object('ok', false, 'error', 'حالة غير صحيحة');
  end if;
  update public.nf_orders set status = p_status where id = p_order_id;
  if not found then return jsonb_build_object('ok', false, 'error', 'الطلب غير موجود'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nf_admin_reports(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers; v_reports jsonb;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null or not public.nf_is_owner(v_customer) then
    return jsonb_build_object('ok', false, 'error', 'هذه اللوحة لصاحب المتجر فقط');
  end if;
  select coalesce(jsonb_agg(jsonb_build_object(
      'id', r.id, 'name', r.name, 'phone', r.phone, 'subject', r.subject,
      'message', r.message, 'status', r.status, 'created_at', r.created_at
    ) order by r.created_at desc), '[]'::jsonb)
    into v_reports from public.nf_reports r;
  return jsonb_build_object('ok', true, 'reports', v_reports);
end $$;

create or replace function public.nf_admin_resolve_report(p_token text, p_report_id bigint)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null or not public.nf_is_owner(v_customer) then
    return jsonb_build_object('ok', false, 'error', 'هذه اللوحة لصاحب المتجر فقط');
  end if;
  update public.nf_reports set status = 'resolved' where id = p_report_id;
  if not found then return jsonb_build_object('ok', false, 'error', 'البلاغ غير موجود'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nf_admin_update_settings(
  p_token text, p_price_baisa int, p_transfer_phone text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_customer public.nf_customers;
begin
  v_customer := public.nf_session_customer(p_token);
  if v_customer.id is null or not public.nf_is_owner(v_customer) then
    return jsonb_build_object('ok', false, 'error', 'هذه اللوحة لصاحب المتجر فقط');
  end if;
  if p_price_baisa is null or p_price_baisa < 1 then
    return jsonb_build_object('ok', false, 'error', 'السعر غير صحيح');
  end if;
  if coalesce(trim(p_transfer_phone), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'رقم التحويل غير صحيح');
  end if;
  update public.nf_settings
     set price_baisa = p_price_baisa, transfer_phone = trim(p_transfer_phone),
         updated_at = now()
   where id = 1;
  return jsonb_build_object('ok', true);
end $$;

-- ---------------------------------------------------------------------
-- صلاحيات تنفيذ الدوال للمفتاح العام (publishable/anon) وللمسجلين
-- ---------------------------------------------------------------------
grant execute on function
  public.nf_get_settings(),
  public.nf_register_customer(text, text, text),
  public.nf_login(text, text),
  public.nf_logout(text),
  public.nf_me(text),
  public.nf_create_order(text, int, text, text),
  public.nf_my_orders(text),
  public.nf_submit_report(text, text, text),
  public.nf_my_reports(text),
  public.nf_admin_orders(text),
  public.nf_admin_set_order_status(text, bigint, text),
  public.nf_admin_reports(text),
  public.nf_admin_resolve_report(text, bigint),
  public.nf_admin_update_settings(text, int, text)
to anon, authenticated;
