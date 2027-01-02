const EVENT_NAME_RE = /^[a-z][a-z0-9_]{1,39}$/;
const SERVER_ONLY_EVENTS = new Set([
  "purchase",
  "refund",
  "checkout_started",
  "checkout_completed",
  "checkout_expired",
  "payment_failed",
  "paid_task",
  "checkout_error",
]);
const ALLOWED_PROPS = {
  page_view: new Set(["entrance", "referrer", "utm_source", "utm_medium", "utm_campaign", "utm_content", "returning", "probe"]),
  task_start: new Set(["retry", "probe"]),
  task_complete: new Set(["probe"]),
  task_error: new Set(["reason", "probe"]),
  export: new Set(["probe"]),
  cta_click: new Set(["moment", "offer_id", "variant", "ref", "sfr", "probe"]),
  paywall_shown: new Set(["moment", "where", "reason", "offer_id", "variant", "ref", "sfr", "probe"]),
  tool_job: new Set(["next", "outcome", "reason", "ms", "lane", "dur_s", "fmt", "kbps", "probe"]),
  first_paid_use: new Set(["plan_id", "probe"]),
};
const UTM_RE = /^[a-zA-Z0-9_.-]{1,40}$/;
const SITE_VERSION_RE = /^[a-zA-Z0-9._-]{1,40}$/;
const SID_RE = /^[a-f0-9]{16}$/;
const NUMERIC_KEYS = new Set(["ms", "dur_s", "kbps"]);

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

function safePath(value) {
  const raw = safeText(value, 1024);
  let p = raw.split("?")[0].split("#")[0];
  try {
    const u = new URL(raw, "https://songbench.invalid");
    if (u.protocol === "http:" || u.protocol === "https:") p = u.pathname;
  } catch (_) {}
  if (!p.startsWith("/")) p = "/" + p;
  return p.slice(0, 512);
}

function safeReferrer(value) {
  const raw = safeText(value, 253).trim().toLowerCase();
  if (!raw) return "";
  let host = raw;
  try {
    host = new URL(raw).hostname;
  } catch (_) {
    host = raw.replace(/^[a-z]+:\/\//, "").split("/")[0].split("?")[0].split("#")[0];
  }
  return host.length <= 253 && /^[a-z0-9.-]+$/.test(host) ? host : "";
}

function sanitizeProps(name, props) {
  if (!props || typeof props !== "object" || Array.isArray(props)) return {};
  const allowed = ALLOWED_PROPS[name] || new Set(["probe"]);
  const result = {};
  for (const [key, value] of Object.entries(props)) {
    if (!allowed.has(key)) continue;
    if (key === "utm_source" || key === "utm_medium" || key === "utm_campaign" || key === "utm_content") {
      if (typeof value === "string" && UTM_RE.test(value)) result[key] = value.slice(0, 40);
      continue;
    }
    if (key === "referrer") {
      const host = safeReferrer(value);
      if (host) result.referrer = host;
      continue;
    }
    if (key === "reason") {
      if (typeof value === "string" && /^[a-z][a-z0-9_]{1,31}$/.test(value)) result.reason = value.slice(0, 32);
      continue;
    }
    if (key === "moment") {
      if (typeof value === "string" && /^[a-z][a-z0-9_]{0,39}$/.test(value)) result.moment = value.slice(0, 40);
      continue;
    }
    if (key === "where") {
      if (typeof value === "string" && /^[a-z][a-z0-9_]{0,31}$/.test(value)) result.where = value.slice(0, 32);
      continue;
    }
    if (key === "sfr" || key === "ref") {
      if (typeof value === "string" && /^[a-f0-9]{16}$/.test(value)) result[key] = value;
      continue;
    }
    if (NUMERIC_KEYS.has(key)) {
      if (typeof value === "number" && Number.isFinite(value)) result[key] = value;
      continue;
    }
    if (typeof value === "boolean") result[key] = value;
    else if (typeof value === "number" && Number.isFinite(value)) result[key] = value;
    else if (typeof value === "string") result[key] = value.slice(0, 80);
  }
  if (props.site_version_id && typeof props.site_version_id === "string" && SITE_VERSION_RE.test(props.site_version_id)) {
    result.site_version_id = props.site_version_id.slice(0, 40);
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
  if (SERVER_ONLY_EVENTS.has(name)) return json({ error: "server_only_event" }, 400);

  const path = safePath(payload && payload.path) || "/";
  const sid = safeText(payload && payload.sid, 32);
  if (sid && !SID_RE.test(sid)) return json({ error: "invalid_sid" }, 400);
  const props = sanitizeProps(name, payload && payload.props);
  if ("probe" in props) {
    if (props.probe) props.probe = 1;
    else delete props.probe;
  }
  if (
    context.request.headers.get("x-shipsite-probe") === "1" ||
    context.request.headers.get("x-shipsite-qa-visit") === "1"
  ) {
    props.probe = 1;
  }

  // Respect visitor DNT/GPC: do not persist a tracking event when the
  // browser explicitly asks not to be tracked.
  if (context.request.headers.get("dnt") === "1" || context.request.headers.get("sec-gpc") === "1") {
    return json({ ok: true, ignored: "dnt" });
  }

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
