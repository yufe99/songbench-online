const EVENT_NAME_RE = /^[a-z][a-z0-9_]{1,39}$/;
const RESERVED_EVENTS = new Set(["purchase", "refund", "checkout_started", "checkout_completed"]);
const ALLOWED_PROPS = {
  page_view: new Set(["entrance", "referrer", "utm_source", "returning", "probe"]),
  task_start: new Set(["retry", "probe"]),
  task_complete: new Set(["probe"]),
  task_error: new Set(["reason", "probe"]),
  export: new Set(["probe"]),
  cta_click: new Set(["moment", "offer_id", "variant", "ref", "sfr", "probe"]),
  paywall_shown: new Set(["moment", "offer_id", "variant", "ref", "sfr", "probe"]),
  tool_job: new Set(["next", "outcome", "reason", "ms", "lane", "dur_s", "fmt", "kbps", "probe"]),
  checkout_started: new Set(["plan_id", "offer_id", "variant", "moment", "ref", "landing", "probe"]),
  checkout_completed: new Set(["plan", "amount_usd", "test", "probe"]),
  first_paid_use: new Set(["plan_id", "probe"]),
  checkout_error: new Set(["reason", "test", "probe"]),
};

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function safeText(value, max = 512) {
  return typeof value === "string" ? value.slice(0, max) : "";
}

function safeId() {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return "evt_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function sanitizeProps(name, props) {
  if (!props || typeof props !== "object" || Array.isArray(props)) return {};
  const allowed = ALLOWED_PROPS[name] || new Set(["probe"]);
  const result = {};
  for (const [key, value] of Object.entries(props)) {
    if (!allowed.has(key)) continue;
    if (typeof value === "boolean") result[key] = value;
    else if (typeof value === "number" && Number.isFinite(value)) result[key] = value;
    else if (typeof value === "string") result[key] = value.slice(0, 80);
  }
  return result;
}

export async function onRequestPost(context) {
  let payload;
  try {
    payload = await context.request.json();
  } catch (_) {
    return json({ error: "invalid_json" }, 400);
  }

  const name = safeText(payload && payload.name, 40);
  if (!EVENT_NAME_RE.test(name)) return json({ error: "invalid_event" }, 400);
  if (RESERVED_EVENTS.has(name)) return json({ error: "reserved_event" }, 400);

  const path = safeText(payload && payload.path, 512) || "/";
  const sid = safeText(payload && payload.sid, 32);
  if (sid && !/^[a-f0-9]{16}$/.test(sid)) return json({ error: "invalid_sid" }, 400);
  const props = sanitizeProps(name, payload && payload.props);
  const db = context.env && context.env.DB;
  if (!db || typeof db.prepare !== "function") {
    return json({ error: "storage_unavailable" }, 503);
  }

  const id = safeId();
  const occurredAt = new Date().toISOString();
  try {
    await db.prepare(
      "INSERT INTO shipsite_events (id, name, path, props, occurred_at, sid) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(id, name, path, JSON.stringify(props), occurredAt, sid).run();
  } catch (_) {
    return json({ error: "storage_unavailable" }, 503);
  }
  return json({ ok: true, id });
}

export async function onRequest(context) {
  if (context.request.method === "POST") return onRequestPost(context);
  return json({ error: "method_not_allowed" }, 405);
}
