-- Card payments through Stripe Checkout.
-- The create-checkout function stores the checkout's id on the booking when it opens the checkout.
alter table public.bookings
  add column stripe_session_id text unique,
  add column payment_status text not null default 'unpaid', -- 'unpaid' | 'paid'
  add column paid_cents integer not null default 0;
