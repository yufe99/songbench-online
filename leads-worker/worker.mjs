// Songbench email capture. The Pages project has no KV/D1 binding and its
// deployment config must not be rewritten (secret env vars), so this small
// Worker owns exactly one route: songbench.online/api/subscribe.
// Addresses land in the songbench-leads KV namespace, one key per address.
export default {
  async fetch(request, env) {
    const json = (body, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const email = String(body?.email ?? "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) {
      return json({ error: "invalid_email" }, 400);
    }
    const source = String(body?.source ?? "site").slice(0, 40);
    await env.LEADS_KV.put(
      `lead:${email}`,
      JSON.stringify({ email, source, at: new Date().toISOString() }),
    );
    return json({ ok: true });
  },
};
