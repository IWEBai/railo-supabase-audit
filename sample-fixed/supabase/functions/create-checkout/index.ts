import Stripe from "npm:stripe@23";
import { createClient } from "npm:@supabase/supabase-js@2";

// Opens a Stripe checkout for the client's own unpaid booking, at the price in the database.
Deno.serve(async (req) => {
  const { booking_id } = await req.json();

  // Identify the caller from their own JWT, using the public anon key.
  const asCaller = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } },
  });
  const { data: { user } } = await asCaller.auth.getUser();
  if (!user) return new Response("Sign in first", { status: 401 });

  const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data: booking } = await admin.from("bookings")
    .select("id, client_id, total_cents, payment_status, stripe_session_id").eq("id", booking_id).maybeSingle();
  if (!booking || booking.client_id !== user.id) return new Response("Booking not found", { status: 404 });
  if (booking.payment_status === "paid") return new Response("This booking is already paid", { status: 409 });

  // The webhook accepts only the checkout stored on the booking, so an earlier one must not stay payable.
  const earlier = booking.stripe_session_id;
  if (earlier) {
    const { status } = await stripe.checkout.sessions.retrieve(earlier);
    if (status === "complete") return new Response("A payment for this booking is on its way", { status: 409 });
    if (status === "open") await stripe.checkout.sessions.expire(earlier);
  }

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ quantity: 1, price_data: { currency: "usd", unit_amount: booking.total_cents, product_data: { name: "Your trip" } } }],
    metadata: { booking_id: booking.id },
    success_url: `${Deno.env.get("SITE_URL")}/bookings`,
  });
  // Store it only if the booking is as it was read: a second tab may have opened a checkout meanwhile.
  const mine = admin.from("bookings").update({ stripe_session_id: session.id })
    .eq("id", booking.id).eq("payment_status", "unpaid").eq("total_cents", booking.total_cents);
  const { data: saved } = await (earlier ? mine.eq("stripe_session_id", earlier) : mine.is("stripe_session_id", null)).select("id");
  if (!saved?.length) {
    await stripe.checkout.sessions.expire(session.id);
    return new Response("The booking changed meanwhile, please try again", { status: 409 });
  }
  return Response.json({ url: session.url });
});
