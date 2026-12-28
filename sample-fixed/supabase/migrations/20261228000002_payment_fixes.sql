-- Fixes for the payment columns.

-- Only the payment webhook may say that a booking is paid. Advisors could set it themselves, on a new
-- booking or an old one, because the rules on bookings choose rows and not columns. The webhook uses the
-- service role, which these grants do not touch.
revoke insert, update on public.bookings from anon, authenticated;

grant insert (advisor_id, client_id, destination, passport_number, total_cents)
  on public.bookings to authenticated;

grant update (destination, passport_number, total_cents)
  on public.bookings to authenticated;
