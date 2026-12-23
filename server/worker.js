// Hjem-dashboard server (Cloudflare Worker)
// - Fast login til SmartThings (OAuth), så dashboardet ikke skal have nye tokens hver dag
// - Tesla Fleet API (kun læsning: batteri, rækkevidde, opladning, lås, temperatur)
// - Serverer Teslas offentlige nøgle på /.well-known/appspecific/com.tesla.3p.public-key.pem
//
// Opsætning i Cloudflare (se vejledningen):
//   KV-binding:  KV
//   Secrets:     DASH_KEY, ST_CLIENT_ID, ST_CLIENT_SECRET, TESLA_CLIENT_ID, TESLA_CLIENT_SECRET
//   Variabler:   ALLOWED_ORIGIN (fx https://nielsennicolaj-design.github.io)
//                TESLA_AUDIENCE (standard: https://fleet-api.prd.eu.vn.cloud.tesla.com)
//                TESLA_CACHE_MIN (standard: 30 minutter mellem bil-opdateringer)

const TESLA_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXw5eZSbZS/AMg8n9I9vROJvR0skH
FYb2KxW2HiUNSl/KAqSkuPrRDbWD4pnhxFNNwH0I8+xfpqXumUBEzNfeNQ==
-----END PUBLIC KEY-----
`;

const ST_API = "https://api.smartthings.com/v1";
const ST_AUTH = "https://api.smartthings.com/oauth/authorize";
const ST_TOKEN = "https://api.smartthings.com/oauth/token";
const ST_SCOPES = "r:devices:* x:devices:* r:locations:* r:scenes:* x:scenes:*";

const TESLA_AUTH = "https://auth.tesla.com/oauth2/v3/authorize";
const TESLA_TOKEN = "https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/token";
const TESLA_SCOPES = "openid offline_access vehicle_device_data";

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = url.origin;
    const cors = {
      "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
      "Access-Control-Allow-Headers": "Content-Type, X-Key",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Max-Age": "86400"
    };
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { ...cors, "Content-Type": "application/json" } });
    const page = (title, text) => new Response(
      `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title}</title>` +
      `<body style="font-family:system-ui;max-width:520px;margin:60px auto;padding:0 20px"><h1>${title}</h1><p>${text}</p></body>`,
      { headers: { "Content-Type": "text/html; charset=utf-8" } });
    const keyOk = () => env.DASH_KEY && (req.headers.get("X-Key") === env.DASH_KEY || url.searchParams.get("key") === env.DASH_KEY);

    try {
      // ---------- Teslas offentlige nøgle ----------
      if (url.pathname === "/.well-known/appspecific/com.tesla.3p.public-key.pem")
        return new Response(TESLA_PUBLIC_KEY, { headers: { "Content-Type": "application/x-pem-file" } });

      if (url.pathname === "/") return page("Hjem-server", "Serveren kører.");

      // ---------- Login-sider (kræver ?key=) ----------
      if (url.pathname === "/st/login" || url.pathname === "/tesla/login") {
        if (!keyOk()) return page("Adgang nægtet", "Forkert eller manglende nøgle i adressen.");
        const state = crypto.randomUUID();
        await env.KV.put("state:" + state, "1", { expirationTtl: 600 });
        const a = url.pathname === "/st/login"
          ? new URL(ST_AUTH + "?" + new URLSearchParams({ response_type: "code", client_id: env.ST_CLIENT_ID, redirect_uri: origin + "/st/callback", scope: ST_SCOPES, state }))
          : new URL(TESLA_AUTH + "?" + new URLSearchParams({ response_type: "code", client_id: env.TESLA_CLIENT_ID, redirect_uri: origin + "/tesla/callback", scope: TESLA_SCOPES, state, locale: "da-DK", prompt_missing_scopes: "true" }));
        return Response.redirect(a.toString(), 302);
      }

      if (url.pathname === "/st/callback" || url.pathname === "/tesla/callback") {
        const state = url.searchParams.get("state"), code = url.searchParams.get("code");
        if (!state || !(await env.KV.get("state:" + state))) return page("Fejl", "Login-forsøget er udløbet. Prøv igen.");
        await env.KV.delete("state:" + state);
        if (!code) return page("Fejl", "Login blev afbrudt: " + (url.searchParams.get("error") || "ukendt"));
        if (url.pathname === "/st/callback") {
          const t = await stTokenRequest(env, { grant_type: "authorization_code", code, redirect_uri: origin + "/st/callback" });
          await env.KV.put("st", JSON.stringify(t));
          return page("SmartThings er forbundet ✔", "Du kan lukke denne side. Dashboardet bruger nu serveren.");
        } else {
          const t = await teslaTokenRequest(env, { grant_type: "authorization_code", code, redirect_uri: origin + "/tesla/callback", audience: aud(env) });
          await env.KV.put("tesla", JSON.stringify(t));
          return page("Tesla er forbundet ✔", "Du kan lukke denne side. Bilerne vises nu i dashboardet.");
        }
      }

      // ---------- Engangs: registrér domænet hos Tesla ----------
      if (url.pathname === "/tesla/register") {
        if (!keyOk()) return page("Adgang nægtet", "Forkert eller manglende nøgle i adressen.");
        const p = await fetch(TESLA_TOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ grant_type: "client_credentials", client_id: env.TESLA_CLIENT_ID, client_secret: env.TESLA_CLIENT_SECRET, scope: "openid vehicle_device_data", audience: aud(env) }) });
        const pt = await p.json();
        if (!pt.access_token) return page("Fejl", "Kunne ikke få partner-token: " + escapeHtml(JSON.stringify(pt)));
        const r = await fetch(aud(env) + "/api/1/partner_accounts", { method: "POST",
          headers: { "Authorization": "Bearer " + pt.access_token, "Content-Type": "application/json" },
          body: JSON.stringify({ domain: url.hostname }) });
        const body = await r.text();
        return page(r.ok ? "Domænet er registreret hos Tesla ✔" : "Fejl ved registrering", escapeHtml(body.slice(0, 600)));
      }

      // ---------- Status til dashboardet ----------
      if (url.pathname === "/status") {
        if (!keyOk()) return json({ error: "forbidden" }, 403);
        return json({ smartthings: !!(await env.KV.get("st")), tesla: !!(await env.KV.get("tesla")) });
      }

      // ---------- SmartThings-proxy ----------
      if (url.pathname.startsWith("/st/api/")) {
        if (!keyOk()) return json({ error: "forbidden" }, 403);
        const tok = await stAccessToken(env);
        if (!tok) return json({ error: "SmartThings er ikke forbundet" }, 401);
        const target = ST_API + url.pathname.slice("/st/api".length) + url.search;
        const r = await fetch(target, { method: req.method, headers: { "Authorization": "Bearer " + tok, "Content-Type": "application/json" },
          body: req.method === "POST" ? await req.text() : undefined });
        // Skriv vores egne links om, så paginering virker gennem proxyen
        const text = (await r.text()).split(ST_API).join(origin + "/st/api");
        return new Response(text, { status: r.status === 401 ? 502 : r.status, headers: { ...cors, "Content-Type": "application/json" } });
      }

      // ---------- Tesla: biler ----------
      if (url.pathname === "/tesla/cars") {
        if (!keyOk()) return json({ error: "forbidden" }, 403);
        const force = url.searchParams.get("refresh") === "1";
        return json(await teslaCars(env, force));
      }

      return json({ error: "not found" }, 404);
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  }
};

const aud = env => env.TESLA_AUDIENCE || "https://fleet-api.prd.eu.vn.cloud.tesla.com";
const escapeHtml = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ---------- SmartThings tokens ----------
async function stTokenRequest(env, params) {
  const r = await fetch(ST_TOKEN, { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + btoa(env.ST_CLIENT_ID + ":" + env.ST_CLIENT_SECRET) },
    body: new URLSearchParams({ client_id: env.ST_CLIENT_ID, ...params }) });
  const t = await r.json();
  if (!t.access_token) throw new Error("SmartThings-login fejlede: " + JSON.stringify(t));
  t.expires_at = Date.now() + (t.expires_in || 86400) * 1000;
  return t;
}
async function stAccessToken(env) {
  const raw = await env.KV.get("st"); if (!raw) return null;
  let t = JSON.parse(raw);
  if (Date.now() > t.expires_at - 5 * 60 * 1000) {
    const n = await stTokenRequest(env, { grant_type: "refresh_token", refresh_token: t.refresh_token });
    if (!n.refresh_token) n.refresh_token = t.refresh_token;
    await env.KV.put("st", JSON.stringify(n)); t = n;
  }
  return t.access_token;
}

// ---------- Tesla tokens ----------
async function teslaTokenRequest(env, params) {
  const r = await fetch(TESLA_TOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: env.TESLA_CLIENT_ID, client_secret: env.TESLA_CLIENT_SECRET, ...params }) });
  const t = await r.json();
  if (!t.access_token) throw new Error("Tesla-login fejlede: " + JSON.stringify(t));
  t.expires_at = Date.now() + (t.expires_in || 28800) * 1000;
  return t;
}
async function teslaAccessToken(env) {
  const raw = await env.KV.get("tesla"); if (!raw) return null;
  let t = JSON.parse(raw);
  if (Date.now() > t.expires_at - 5 * 60 * 1000) {
    const n = await teslaTokenRequest(env, { grant_type: "refresh_token", refresh_token: t.refresh_token });
    await env.KV.put("tesla", JSON.stringify(n)); t = n;
  }
  return t.access_token;
}

// ---------- Tesla data med cache (hver forespørgsel koster penge hos Tesla) ----------
async function teslaCars(env, force) {
  const cacheMin = parseInt(env.TESLA_CACHE_MIN || "30", 10);
  const cached = JSON.parse((await env.KV.get("tesla:cache")) || "null");
  if (cached && !force && Date.now() - cached.at < cacheMin * 60 * 1000) return cached;
  // Manuel opdatering højst hvert 5. minut
  if (cached && force && Date.now() - cached.at < 5 * 60 * 1000) return cached;

  const tok = await teslaAccessToken(env);
  if (!tok) return { error: "Tesla er ikke forbundet", cars: [] };
  const H = { "Authorization": "Bearer " + tok };
  const list = await (await fetch(aud(env) + "/api/1/vehicles", { headers: H })).json();
  const prev = {}; (cached && cached.cars || []).forEach(c => prev[c.vin] = c);

  const cars = [];
  for (const v of (list.response || [])) {
    const base = { vin: v.vin, name: v.display_name || "Tesla", state: v.state };
    if (v.state !== "online") { cars.push({ ...(prev[v.vin] || {}), ...base }); continue; }   // vækker aldrig bilen
    const r = await fetch(aud(env) + "/api/1/vehicles/" + v.vin + "/vehicle_data?endpoints=" +
      encodeURIComponent("charge_state;climate_state;vehicle_state;vehicle_config"), { headers: H });
    if (!r.ok) { cars.push({ ...(prev[v.vin] || {}), ...base }); continue; }
    const d = (await r.json()).response || {};
    const cs = d.charge_state || {}, cl = d.climate_state || {}, vs = d.vehicle_state || {}, vc = d.vehicle_config || {};
    cars.push({ ...base,
      model: vc.car_type || "",
      battery: cs.battery_level, rangeKm: cs.battery_range != null ? Math.round(cs.battery_range * 1.609) : null,
      charging: cs.charging_state, chargeKw: cs.charger_power, chargeLimit: cs.charge_limit_soc,
      minutesToFull: cs.minutes_to_full_charge,
      locked: vs.locked, sentry: vs.sentry_mode, odometerKm: vs.odometer != null ? Math.round(vs.odometer * 1.609) : null,
      insideC: cl.inside_temp, outsideC: cl.outside_temp, climateOn: cl.is_climate_on,
      updated: Date.now() });
  }
  const out = { at: Date.now(), cars };
  await env.KV.put("tesla:cache", JSON.stringify(out));
  return out;
}
