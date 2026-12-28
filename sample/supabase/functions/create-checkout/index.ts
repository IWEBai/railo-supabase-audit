import Stripe from "npm:stripe@23";
import { createClient } from "npm:@supabase/supabase-js@2";

// Opens a Stripe checkout for a booking. The page sends the booking and its price, then goes to the address.
Deno.serve(async (req) => {
  const { booking_id, amount } = await req.json();
  const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ quantity: 1, price_data: { currency: "usd", unit_amount: amount, product_data: { name: "Your trip" } } }],
    metadata: { booking_id },
    success_url: `${Deno.env.get("SITE_URL")}/bookings`,
  });
  await admin.from("bookings").update({ stripe_session_id: session.id }).eq("id", booking_id);
  return Response.json({ url: session.url });
});
