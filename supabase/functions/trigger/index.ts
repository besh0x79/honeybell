import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

declare const EdgeRuntime: { waitUntil(p: Promise<unknown>): void };

const PIXEL = Uint8Array.from(
  atob("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"),
  (c) => c.charCodeAt(0),
);

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);
const BOT_TOKEN = Deno.env.get("TELEGRAM_BOT_TOKEN");

const PREVIEW_PATTERN =
  /(whatsapp|slackbot|facebookexternalhit|twitterbot|telegrambot|skypeuripreview|linkedinbot|discordbot|googleimageproxy|microsoft office|outlook)/i;
const SCRIPT_PATTERN = /(curl|wget|python|go-http|java\/|okhttp|libwww|scrapy|httpclient|nikto|nmap|masscan|zgrab|sqlmap|nuclei|bot|crawler|scanner)/i;

function pixelResponse() {
  return new Response(PIXEL, {
    status: 200,
    headers: { "Content-Type": "image/gif", "Cache-Control": "no-store, no-cache, must-revalidate" },
  });
}

// Deterministic fake .env: the same token always produces the same file.
// Every field gets its own hash stream, so no value shares characters with another.
async function fakeEnv(key: string, useUrl: string): Promise<string> {
  const enc = new TextEncoder();
  const stream = async (label: string, n: number) => {
    const out: number[] = [];
    for (let i = 0; out.length < n; i++) {
      out.push(...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`honeybell:${key}:${label}:${i}`))));
    }
    return out.slice(0, n);
  };
  const pick = async (label: string, n: number, set: string) =>
    (await stream(label, n)).map((b) => set[b % set.length]).join("");
  const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const HEX = "0123456789abcdef";
  const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const appKey = btoa(String.fromCharCode(...(await stream("app_key", 32))));
  return [
    "APP_NAME=Production API",
    "APP_ENV=production",
    "APP_DEBUG=false",
    `APP_KEY=base64:${appKey}`,
    "",
    "DB_CONNECTION=pgsql",
    "DB_HOST=db-primary.internal",
    "DB_PORT=5432",
    "DB_DATABASE=app_prod",
    "DB_USERNAME=app_admin",
    `DB_PASSWORD=${await pick("db_password", 20, ALNUM)}`,
    "",
    `JWT_SECRET=${await pick("jwt_secret", 64, HEX)}`,
    "",
    `STRIPE_SECRET_KEY=sk_live_${await pick("stripe", 24, ALNUM)}`,
    `AWS_ACCESS_KEY_ID=AKIA${await pick("aws_id", 16, B32)}`,
    `AWS_SECRET_ACCESS_KEY=${await pick("aws_secret", 40, ALNUM)}`,
    "",
    `PAYMENTS_API_URL=${useUrl}`,
    "",
  ].join("\n");
}

function envResponse(body: string, cors = false) {
  const h: Record<string, string> = { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" };
  if (cors) h["Access-Control-Allow-Origin"] = "*";
  return new Response(body, { status: 200, headers: h });
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function parseDevice(ua: string): string {
  const browser = /edg\//i.test(ua) ? "Edge" : /chrome|crios/i.test(ua) ? "Chrome"
    : /firefox|fxios/i.test(ua) ? "Firefox" : /safari/i.test(ua) ? "Safari"
    : SCRIPT_PATTERN.test(ua) ? "Script/Bot" : "Unknown browser";
  const os = /windows/i.test(ua) ? "Windows" : /android/i.test(ua) ? "Android"
    : /iphone|ipad|ios/i.test(ua) ? "iOS" : /mac os/i.test(ua) ? "macOS"
    : /linux/i.test(ua) ? "Linux" : "Unknown OS";
  return `${browser} on ${os}`;
}

function flag(cc: string | null): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return "🌍";
  return String.fromCodePoint(...cc.toUpperCase().split("").map((c) => 127397 + c.charCodeAt(0)));
}

type Geo = {
  country: string | null; city: string | null; region: string | null;
  lat: number | null; lng: number | null; asn: string | null; isp: string | null;
  proxy: boolean | null; hosting: boolean | null; mobile: boolean | null;
};

async function enrich(ip: string | null): Promise<Geo | null> {
  if (!ip) return null;
  try {
    const r = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,countryCode,regionName,city,lat,lon,isp,as,mobile,proxy,hosting`,
      { signal: AbortSignal.timeout(3000) },
    );
    const d = await r.json();
    if (d.status !== "success") return null;
    return {
      country: d.countryCode ?? null, city: d.city ?? null, region: d.regionName ?? null,
      lat: d.lat ?? null, lng: d.lon ?? null, asn: d.as ?? null, isp: d.isp ?? null,
      proxy: d.proxy ?? null, hosting: d.hosting ?? null, mobile: d.mobile ?? null,
    };
  } catch (e) {
    console.error("enrich failed:", String(e));
    return null;
  }
}

function score(ua: string, isPreview: boolean, geo: Geo | null, seenHost: string | null, event: string | null): { score: number; reasons: string[] } {
  if (isPreview) return { score: 5, reasons: ["Looks like an automatic link preview"] };
  // A clone of your site is a serious signal on its own
  let s = seenHost ? 75 : event === "use" ? 85 : event === "fetch" ? 45 : 30;
  const reasons = [seenHost ? "Your site is being served from an unauthorized domain"
    : event === "use" ? "Fake credentials from your bait were used"
    : event === "fetch" ? "Your fake .env file was fetched" : "Bait was accessed"];
  if (!ua) { s += 20; reasons.push("No User-Agent"); }
  else if (SCRIPT_PATTERN.test(ua)) { s += event === "fetch" ? 15 : 40; reasons.push("Script or scanner User-Agent"); } // scanners fetching /.env is routine
  if (geo?.hosting) { s += 25; reasons.push("Datacenter / hosting IP"); }
  if (geo?.proxy) { s += 20; reasons.push("VPN / proxy / Tor"); }
  if (geo?.mobile) { s -= 10; reasons.push("Mobile carrier network"); }
  return { score: Math.max(0, Math.min(100, s)), reasons };
}

const level = (n: number) => (n >= 60 ? "🔴 High" : n >= 30 ? "🟠 Medium" : "🟢 Low");

async function sendAlert(o: {
  tokenId: string; userId: string; label: string; type: string; ip: string | null;
  ua: string; geo: Geo | null; country: string | null; isPreview: boolean; sc: number;
  reasons: string[]; seenHost: string | null; event: string | null;
}) {
  if (!BOT_TOKEN) return;

  const { data: settings } = await supabase
    .from("alert_settings").select("telegram_chat_id, cooldown_minutes")
    .eq("user_id", o.userId).maybeSingle();
  const chatId = settings?.telegram_chat_id;
  if (!chatId) return;

  const cooldown = settings?.cooldown_minutes ?? 5;
  const now = new Date();
  let q = supabase.from("tokens").update({ last_alert_at: now.toISOString() }).eq("id", o.tokenId);
  if (cooldown > 0) {
    const cutoff = new Date(now.getTime() - cooldown * 60_000).toISOString();
    q = q.or(`last_alert_at.is.null,last_alert_at.lt.${cutoff}`);
  }
  const { data: claimed } = await q.select("id");
  if (!claimed || claimed.length === 0) return;

  const g = o.geo;
  const where = [g?.city, g?.region, o.country].filter(Boolean).join(", ");
  const tags = [g?.hosting && "Datacenter", g?.proxy && "VPN/Proxy", g?.mobile && "Mobile"].filter(Boolean).join(" · ");
  const lines = [
    "🍯🔔 <b>HoneyBell Alert!</b>",
    o.seenHost
      ? `🕵️ <b>Clone detected!</b> "<b>${esc(o.label)}</b>" is running on:\n<code>${esc(o.seenHost)}</code>`
      : o.event === "use"
        ? `🔑 <b>Fake credentials were USED!</b> Someone called the API URL inside "<b>${esc(o.label)}</b>"`
        : o.event === "fetch"
          ? `📂 Your fake .env "<b>${esc(o.label)}</b>" was fetched`
          : `Someone touched your bait "<b>${esc(o.label)}</b>"`,
    "",
    `<b>Threat:</b> ${level(o.sc)} (${o.sc}/100)`,
    `<b>${o.seenHost ? "Visitor IP" : "IP"}:</b> <code>${esc(o.ip ?? "unknown")}</code> ${flag(o.country)}`,
    where ? `<b>Location:</b> ${esc(where)}` : "",
    g?.isp ? `<b>Network:</b> ${esc(g.isp)}${g.asn ? " (" + esc(g.asn.split(" ")[0]) + ")" : ""}` : "",
    tags ? `<b>Flags:</b> ${esc(tags)}` : "",
    `<b>Device:</b> ${esc(parseDevice(o.ua))}`,
    `<b>Why:</b> ${esc(o.reasons.join("; "))}`,
    `<b>Time:</b> ${now.toISOString().slice(11, 16)} UTC`,
  ].filter(Boolean);
  if (o.isPreview) lines.push("", "⚠️ Possibly an automatic link preview (not a real person).");

  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text: lines.join("\n"), parse_mode: "HTML", disable_web_page_preview: true }),
  });
  if (!res.ok) console.error("telegram failed:", res.status, await res.text());
}

async function checkMultiBait(o: {
  hitId: number; tokenId: string; userId: string; ip: string | null;
  isPreview: boolean; seenHost: string | null; country: string | null;
}) {
  // Same IP touching different baits = someone exploring, not a stray click
  if (!BOT_TOKEN || !o.ip || o.isPreview || o.seenHost) return;
  const { data: toks } = await supabase.from("tokens").select("id, label").eq("user_id", o.userId);
  if (!toks || toks.length < 2) return;
  const { data: hits } = await supabase.from("hits").select("id, token_id")
    .in("token_id", toks.map((x) => x.id)).eq("ip", o.ip).eq("is_preview", false).is("seen_host", null);
  if (!hits) return;
  const distinct = new Set(hits.map((h) => h.token_id));
  const firstOnThisBait = !hits.some((h) => h.token_id === o.tokenId && h.id !== o.hitId);
  if (distinct.size < 2 || !firstOnThisBait) return;

  const { data: s } = await supabase.from("alert_settings").select("telegram_chat_id").eq("user_id", o.userId).maybeSingle();
  if (!s?.telegram_chat_id) return;
  const labels = toks.filter((x) => distinct.has(x.id)).map((x) => `• ${esc(x.label)}`).join("\n");
  const text = [
    "🚨 <b>Attacker pattern!</b>",
    `The same IP has now touched <b>${distinct.size}</b> different baits:`,
    labels,
    "",
    `<b>IP:</b> <code>${esc(o.ip)}</code> ${flag(o.country)}`,
    "This looks like someone exploring, not a stray click.",
  ].join("\n");
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: s.telegram_chat_id, text, parse_mode: "HTML", disable_web_page_preview: true }),
  });
  if (!res.ok) console.error("telegram (pattern) failed:", res.status, await res.text());
}

async function process(o: {
  hitId: number; tokenId: string; userId: string; label: string; type: string;
  ip: string | null; ua: string; country: string | null; isPreview: boolean; seenHost: string | null; event: string | null;
}) {
  const geo = o.isPreview ? null : await enrich(o.ip);
  const { score: sc, reasons } = score(o.ua, o.isPreview, geo, o.seenHost, o.event);
  const country = geo?.country ?? o.country;

  const { error } = await supabase.from("hits").update({
    country, city: geo?.city, region: geo?.region, lat: geo?.lat, lng: geo?.lng,
    asn: geo?.asn, isp: geo?.isp, is_proxy: geo?.proxy, is_hosting: geo?.hosting,
    is_mobile: geo?.mobile, threat_score: sc, threat_reasons: reasons,
  }).eq("id", o.hitId);
  if (error) console.error("update hit failed:", error.message);

  await sendAlert({ ...o, geo, country, sc, reasons });
  await checkMultiBait({ ...o, country }).catch((e) => console.error("pattern error:", String(e)));
}

Deno.serve(async (req) => {
  const url = new URL(req.url);
  const key = url.searchParams.get("k") ?? "";
  if (!/^[a-f0-9]{32}$/.test(key)) return pixelResponse();

  const { data: token } = await supabase
    .from("tokens").select("id, user_id, label, type, active, allowed_hosts")
    .eq("token_key", key).maybeSingle();
  if (!token || !token.active) return pixelResponse();

  // Clone detector: ignore visits from your own domains, flag everything else
  let seenHost: string | null = null;
  if (token.type === "clone_detector") {
    const raw = (url.searchParams.get("d") ?? "").toLowerCase().slice(0, 253);
    const host = /^[a-z0-9.\-:\[\]]*$/.test(raw) ? raw : "invalid-host";
    if (host && (token.allowed_hosts ?? []).includes(host)) return pixelResponse();
    seenHost = host || "(local file)";
  }

  // Fake .env bait: "preview" returns the file without recording a hit (used by the Download button)
  let event: string | null = null;
  const useUrl = `${Deno.env.get("SUPABASE_URL")}/functions/v1/trigger?k=${key}&s=use`;
  if (token.type === "env_file") {
    const stage = url.searchParams.get("s");
    if (stage === "preview") return envResponse(await fakeEnv(key, useUrl), true);
    event = stage === "use" ? "use" : "fetch";
  }

  // Rate limit: max 30 hits per minute per token
  const { data: allowed } = await supabase.rpc("can_record_hit", { p_token: token.id });
  if (allowed === false) return pixelResponse();

  const ua = req.headers.get("user-agent") ?? "";
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || null;
  // Word identifies itself as "Microsoft Office", so docx baits must skip the link-preview filter
  const isPreview = token.type === "docx" ? false : PREVIEW_PATTERN.test(ua);

  // Store only a few useful headers (the full set is the biggest column and the free database is small)
  const headers: Record<string, string> = {};
  for (const k of ["accept-language", "sec-ch-ua", "sec-ch-ua-platform", "sec-fetch-site", "origin"]) {
    const v = req.headers.get(k);
    if (v) headers[k] = v.slice(0, 200);
  }

  const { data: hit, error } = await supabase.from("hits").insert({
    token_id: token.id, ip, user_agent: ua.slice(0, 400), country: req.headers.get("cf-ipcountry"),
    referrer: req.headers.get("referer")?.slice(0, 300) ?? null, headers, is_preview: isPreview, seen_host: seenHost, event,
  }).select("id").single();

  if (error || !hit) {
    console.error("insert hit failed:", error?.message);
    return pixelResponse();
  }

  EdgeRuntime.waitUntil(
    process({
      hitId: hit.id, tokenId: token.id, userId: token.user_id, label: token.label,
      type: token.type, ip, ua, country: req.headers.get("cf-ipcountry"), isPreview, seenHost, event,
    }).catch((e) => console.error("process error:", String(e))),
  );

  if (event === "fetch") return envResponse(await fakeEnv(key, useUrl));
  if (event === "use") {
    return new Response(JSON.stringify({ error: "invalid_api_key" }), {
      status: 401, headers: { "Content-Type": "application/json" },
    });
  }
  return pixelResponse();
});