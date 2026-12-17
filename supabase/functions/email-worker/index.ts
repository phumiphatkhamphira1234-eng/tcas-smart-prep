// Smart SciPrep transactional email queue worker.
// Only the Supabase service_role JWT may invoke this function.
// RESEND_API_KEY is required; EMAIL_FROM defaults to Resend's test sender.
const projectUrl = Deno.env.get("SUPABASE_URL") ?? "";
const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const resendApiKey = Deno.env.get("RESEND_API_KEY") ?? "";
const fromAddress = Deno.env.get("EMAIL_FROM") ?? "onboarding@resend.dev";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

async function rpc(name: string, args: Record<string, unknown>) {
  const response = await fetch(`${projectUrl}/rest/v1/rpc/${name}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      apikey: serviceRoleKey,
      Authorization: `Bearer ${serviceRoleKey}`,
    },
    body: JSON.stringify(args),
  });
  if (!response.ok) throw new Error(`Supabase RPC ${name} failed (${response.status})`);
  return response.status === 204 ? null : await response.json();
}

Deno.serve(async (request: Request) => {
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  if (!projectUrl || !serviceRoleKey) return json({ error: "Worker is not configured" }, 503);

  const authorization = request.headers.get("Authorization") ?? "";
  if (authorization !== `Bearer ${serviceRoleKey}`) {
    return json({ error: "Unauthorized" }, 401);
  }
  if (!resendApiKey) return json({ error: "Email provider is not configured yet" }, 503);

  try {
    const claimed = await rpc("staff_claim_email_batch", { p_limit: 10 });
    const messages = Array.isArray(claimed) ? claimed : [];
    let sent = 0;
    let failed = 0;

    for (const message of messages) {
      let success = false;
      let errorCode: string | null = null;
      try {
        const response = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${resendApiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from: fromAddress,
            to: [message.recipient_email],
            subject: message.subject,
            text: message.body,
          }),
        });
        success = response.ok;
        if (!success) errorCode = `Resend HTTP ${response.status}`;
      } catch {
        errorCode = "Email provider request failed";
      }

      await rpc("staff_complete_email", {
        p_id: message.id,
        p_success: success,
        p_error: errorCode,
      });
      if (success) sent += 1;
      else failed += 1;
    }

    return json({ processed: messages.length, sent, failed });
  } catch {
    // Avoid returning recipient addresses, message bodies, or provider secrets.
    return json({ error: "Email worker could not process the queue" }, 500);
  }
});
