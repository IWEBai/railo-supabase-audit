-- Card payments through Stripe Checkout.
-- The server stores the checkout's id on the booking when it opens the checkout. That step talks to
-- Stripe and is not part of this sample; the job file fills the column in instead.
alter table public.bookings
  add column stripe_session_id text unique,
  add column payment_status text not null default 'unpaid', -- 'unpaid' | 'paid'
  add column paid_cents integer not null default 0;
