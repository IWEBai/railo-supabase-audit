// Stripe calls this when a checkout finishes. Marks the booking as paid.
const bookings = `${Deno.env.get("SUPABASE_URL")}/rest/v1/bookings`;
const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const headers = { apikey: key, Authorization: `Bearer ${key}`, "Content-Type": "application/json" };

Deno.serve(async (req) => {
  const event = await req.json();
  if (event.type === "checkout.session.completed" || event.type === "checkout.session.async_payment_succeeded") {
    const session = event.data.object;
    const booking = `${bookings}?id=eq.${session.metadata.booking_id}`;
    const [{ paid_cents }] = await (await fetch(`${booking}&select=paid_cents`, { headers })).json();
    await fetch(booking, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ payment_status: "paid", paid_cents: paid_cents + session.amount_total }),
    });
  }
  return Response.json({ received: true });
});
