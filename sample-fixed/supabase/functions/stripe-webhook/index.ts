// Stripe calls this when a checkout is paid. Marks the booking as paid.
//
// Stripe cannot log in, so the signature takes the place of a login: only Stripe and this server know
// STRIPE_WEBHOOK_SECRET. Nothing in the message is used before the signature has been checked.
const bookings = `${Deno.env.get("SUPABASE_URL")}/rest/v1/bookings`;
const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const secret = Deno.env.get("STRIPE_WEBHOOK_SECRET");
const MAX_AGE_SECONDS = 300;

Deno.serve(async (req) => {
  if (!secret) return new Response("STRIPE_WEBHOOK_SECRET is not set", { status: 500 });
  const body = await req.text();
  if (!(await isFromStripe(body, req.headers.get("Stripe-Signature") ?? "", secret))) {
    return new Response("Bad signature", { status: 400 });
  }

  const event = JSON.parse(body);
  const session = event.data.object;
  const received = Response.json({ received: true });
  if (event.type !== "checkout.session.completed" && event.type !== "checkout.session.async_payment_succeeded") return received;
  // "completed" also arrives for bank payments whose money is still on its way.
  if (session.payment_status !== "paid" || session.currency !== "usd" || !session.metadata?.booking_id) return received;

  // One update that applies only to the booking this checkout was opened for, at its full price, and only
  // while it is unpaid. A repeat of the message finds nothing left to change.
  const match = new URLSearchParams({
    id: `eq.${session.metadata.booking_id}`,
    stripe_session_id: `eq.${session.id}`,
    total_cents: `eq.${session.amount_total}`,
    payment_status: "eq.unpaid",
  });
  const saved = await fetch(`${bookings}?${match}`, {
    method: "PATCH",
    headers: { apikey: key, Authorization: `Bearer ${key}`, "Content-Type": "application/json", Prefer: "return=representation" },
    body: JSON.stringify({ payment_status: "paid", paid_cents: session.amount_total }),
  });
  if (!saved.ok) return new Response("Could not save the payment", { status: 500 }); // Stripe sends it again later
  if ((await saved.json()).length === 0) console.warn(`No unpaid booking matches checkout ${session.id}`);
  return received;
});

// Stripe-Signature is "t=<time>,v1=<HMAC-SHA256 of time.body>", with more than one v1 while a secret is replaced.
async function isFromStripe(body: string, header: string, secret: string): Promise<boolean> {
  const parts = header.split(",").map((part) => part.trim().split("="));
  const time = parts.find(([name]) => name === "t")?.[1] ?? "";
  if (!/^\d+$/.test(time) || Math.abs(Date.now() / 1000 - Number(time)) > MAX_AGE_SECONDS) return false;
  const text = new TextEncoder();
  const hmac = await crypto.subtle.importKey("raw", text.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  for (const [name, value] of parts) {
    if (name !== "v1" || !/^[0-9a-f]{64}$/.test(value)) continue;
    const signature = Uint8Array.from(value.match(/../g)!, (pair) => parseInt(pair, 16));
    if (await crypto.subtle.verify("HMAC", hmac, signature, text.encode(`${time}.${body}`))) return true;
  }
  return false;
}
