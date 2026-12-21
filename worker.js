// The Dram Room — snap a whiskey bottle, shelf or menu; get a personal score, tasting notes, wishlist and bar tracking.
// Built from the shared drinks app (same code as Winer) with the whiskey pack. Matching runs in the phone's browser.
// Bindings: AI (Workers AI), DB (D1 database, tables in schema.sql), IMAGES (R2 bucket for photos and backups).
// Settings: ACCESS_TEAM, ACCESS_AUD, ALLOWED_EMAIL (required; comma separated for more than one person), PROFILE (JSON),
//           ANTHROPIC_API_KEY + APIFY_TOKEN (optional paid extras).
// Optional: IMG_HOSTS (extra image hosts for /img, comma separated), CHAT_COPY=1 (keep JSON copies of the log in R2 for outside tools).

// ---------- lock: Cloudflare Access (email login) ----------
let CERTS = null, CERTS_AT = 0;
function b64urlBytes(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
function b64urlJson(s) { return JSON.parse(new TextDecoder().decode(b64urlBytes(s))); }
async function certs(team, force) {
  if (!force && CERTS && Date.now() - CERTS_AT < 3600e3) return CERTS;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  CERTS = await r.json(); CERTS_AT = Date.now(); return CERTS;
}
function cookie(req, name) { const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)")); return m ? m[1] : null; }
async function who(request, env) {
  const url = new URL(request.url);
  if (env.DEV_OPEN === "1" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")) return "dev@localhost";
  const token = request.headers.get("Cf-Access-Jwt-Assertion") || cookie(request, "CF_Authorization");
  const allow = String(env.ALLOWED_EMAIL || "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
  if (!token || !env.ACCESS_TEAM || !env.ACCESS_AUD || !allow.length) return null;
  try {
    const [h, p, s] = token.split(".");
    const head = b64urlJson(h), body = b64urlJson(p);
    let ks = await certs(env.ACCESS_TEAM), jwk = (ks.keys || []).find((k) => k.kid === head.kid);
    if (!jwk) { ks = await certs(env.ACCESS_TEAM, true); jwk = (ks.keys || []).find((k) => k.kid === head.kid); }
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlBytes(s), new TextEncoder().encode(h + "." + p));
    const aud = Array.isArray(body.aud) ? body.aud : [body.aud];
    if (!ok || !aud.includes(env.ACCESS_AUD) || body.exp * 1000 < Date.now() || body.iss !== `https://${env.ACCESS_TEAM}`) return null;
    if (!allow.includes(String(body.email || "").toLowerCase())) return null;
    return body.email;
  } catch { return null; }
}

// ---------- refuse changes sent from other websites; don't allow framing ----------
function fromThisSite(request, url) {
  if (request.method === "GET" || request.method === "HEAD") return true;
  const o = request.headers.get("Origin");
  if (o) return o === url.origin;
  return request.headers.get("Sec-Fetch-Site") === "same-origin";
}
const SEC_HEADERS = { "x-frame-options": "DENY", "content-security-policy": "frame-ancestors 'none'", "x-content-type-options": "nosniff" };
function withSec(res) { const r = new Response(res.body, res); for (const k in SEC_HEADERS) r.headers.set(k, SEC_HEADERS[k]); return r; }
const ICON192 = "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";
const ICON512 = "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";
const SW_JS = "self.addEventListener('install',function(){self.skipWaiting()});self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim())});self.addEventListener('fetch',function(e){var u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin)return;if(u.pathname==='/'||u.pathname==='/cache'||u.pathname==='/cellar'){e.respondWith(fetch(e.request).then(function(r){if(r.ok){var c=r.clone();caches.open('dram2').then(function(x){x.put(e.request,c)})}return r}).catch(function(){return caches.match(e.request)}))}});";
const MODELS = {
  scout: { id: "@cf/meta/llama-4-scout-17b-16e-instruct", extra: {} },
  gemma: { id: "@cf/google/gemma-4-26b-a4b-it", extra: { chat_template_kwargs: { enable_thinking: false } } },
  qwen: { id: "@cf/qwen/qwen3.8-27b", extra: { chat_template_kwargs: { enable_thinking: false } } },
};
const DEFAULT_MODEL = "gemma";

const PROMPT = `You are reading a whiskey bottle label. Extract what is printed on it.
Return ONLY a JSON object, no other text:
{"winery": "...", "wine_name": "...", "vintage": 12 or null, "region": "...", "grape": "...", "distillery": "...", "abv": 46 or null, "other_text": "..."}
- winery: the brand name on the bottle (e.g. "Nikka", "Laphroaig", "Old Fitzgerald").
- wine_name: the specific bottling or expression (e.g. "From the Barrel", "Quarter Cask"); use the brand again if the bottle is just the brand plus an age.
- vintage: the age statement in years (a number like 12) only if printed, else null. Never put a year like 2019 here.
- region: region if printed (e.g. "Islay", "Speyside", "Kentucky").
- grape: the style if printed (e.g. "Single Malt Scotch", "Straight Bourbon", "Rye").
- distillery: only if printed, else null. abv: number if printed.
- other_text: other prominent words (cask, finish, batch, "cask strength"), comma separated.
Use null for anything not visible. Do not guess.`;
function parseJson(text) {
  if (!text) return null;
  if (typeof text === "object") return text;
  const t = String(text).replace(/<think>[\s\S]*?<\/think>/g, "");
  const m = t.match(/\{[\s\S]*\}/);
  if (!m) return null;
  try { return JSON.parse(m[0]); } catch { return null; }
}
async function readLabel(env, modelKey, imageUrl) {
  const m = MODELS[modelKey] || MODELS[DEFAULT_MODEL];
  const t0 = Date.now();
  const out = await env.AI.run(m.id, {
    messages: [{ role: "user", content: [{ type: "text", text: PROMPT }, { type: "image_url", image_url: { url: imageUrl } }] }],
    max_tokens: 300, temperature: 0, ...m.extra,
  });
  const ms = Date.now() - t0;
  const raw = out?.response ?? out?.choices?.[0]?.message?.content ?? out;
  const read = parseJson(raw);
  return { model: modelKey, ms, read, raw: read ? undefined : String(typeof raw === "string" ? raw : JSON.stringify(raw)).slice(0, 300) };
}

// ---------------- whiskey: no Vivino; flavor profiles (free Cloudflare text model) + community score from Wine-Searcher users (Apify) ----------------
const UA = { "User-Agent": "DramRoom/1.0 (self-hosted personal whiskey app)" };
const vivinoOn = () => false;
function setUA() {}
async function vivino() { return { found: false, off: true }; }
const FLAVOR_AXES = ["peat", "smoke", "maritime", "nutty", "sherry", "fruit", "spice", "sweet", "floral"];
const STYLES = ["Scotch single malt", "Scotch blended malt", "Scotch blend", "Japanese single malt", "Japanese blended malt", "Japanese blend", "Irish single pot still", "Irish single malt", "Irish blend", "Bourbon", "Tennessee whiskey", "Rye", "American single malt", "Canadian blend", "World single malt", "World rye-malt", "Other"];
const PROFILE_PROMPT = (items) => `You are a whiskey expert building flavor profiles. For each whiskey below, identify it and rate its typical flavor on 0-5 scales.
Axes (keep peat and smoke separate; they are different things):
- peat: earthy, mossy, medicinal, iodine/phenolic character from peat-dried malt
- smoke: wood smoke, char, campfire, BBQ, ash (NOT peat)
- maritime: brine, salt, sea air, coastal
- nutty: nuts, peanut, almond, marzipan, nutty malt
- sherry: sherry, wine or port cask richness, dried fruit, raisin
- fruit: fresh orchard, citrus or tropical fruit
- spice: pepper, rye spice, cinnamon, clove, bite
- sweet: vanilla, caramel, honey, toffee
- floral: flowers, heather, perfume, delicate
Calibration examples: Laphroaig 10 = peat 5, smoke 4, maritime 3, nutty 1, sherry 0, fruit 1, spice 2, sweet 2, floral 0. Bunnahabhain 12 = peat 1, smoke 0, maritime 4, nutty 4, sherry 3, fruit 3, spice 1, sweet 3, floral 1. Hibiki Harmony = peat 0, smoke 1, maritime 0, nutty 1, sherry 1, fruit 3, spice 1, sweet 3, floral 4.
style must be one of: ${STYLES.join(", ")}.
Never guess facts. Use null for distillery, age, abv, region or cask unless you are sure for this exact bottling or it is written in the text given. If you do not recognise the bottle (known false), region and abv must be null.
Reply with ONLY a JSON array, one object per whiskey, same order:
[{"brand":"...","distillery":"..." or null,"name":"expression or brand","age":"12" or null,"abv":46 or null,"style":"...","country":"...","region":"e.g. Islay, Speyside, Kentucky" or null,"cask":"short cask note" or null,"known":true if you recognise this exact bottling else false,"flavor":{"peat":0,"smoke":0,"maritime":0,"nutty":0,"sherry":0,"fruit":0,"spice":0,"sweet":0,"floral":0}}]
Whiskeys:
${items.map((x, i) => `${i + 1}. ${[x.brand, x.distillery, x.name, x.age ? x.age + " year" : "", x.abv ? x.abv + "% abv" : "", x.other || x.text || ""].filter(Boolean).join(" | ")}`).join("\n")}`;
const ageOf = (a) => { const m = String(a == null ? "" : a).match(/\d+/); return m ? m[0] : ""; };
function qkey(x) { return "q:" + nrm([x.brand, x.distillery, x.name, ageOf(x.age), x.text].filter(Boolean).join(" ")); }
async function profiles(env, items) {
  items = (items || []).slice(0, 40);
  const keys = items.map(qkey), out = new Array(items.length).fill(null);
  if (env.DB && keys.length) {
    const rs = (await env.DB.prepare(`SELECT qkey, data FROM profiles WHERE qkey IN (${keys.map(() => "?").join(",")})`).bind(...keys).all()).results;
    const m = new Map(rs.map((r) => [r.qkey, JSON.parse(r.data)]));
    keys.forEach((k, i) => { if (m.has(k)) out[i] = m.get(k); });
  }
  const miss = items.map((x, i) => (out[i] ? -1 : i)).filter((i) => i >= 0);
  const T = WRITE_MODELS.gemma;
  for (let s = 0; s < miss.length; s += 12) { // batches of 12 keep each call fast
    const idx = miss.slice(s, s + 12);
    try {
      const r = await env.AI.run(T.id, { messages: [{ role: "user", content: PROFILE_PROMPT(idx.map((i) => items[i])) }], max_tokens: 300 * idx.length + 200, temperature: 0, ...T.extra });
      const raw = String(r?.response ?? r?.choices?.[0]?.message?.content ?? "").replace(/<think>[\s\S]*?<\/think>/g, "");
      let arr = []; const am = raw.match(/\[[\s\S]*\]/); try { arr = am ? JSON.parse(am[0]) : []; } catch (_) {}
      idx.forEach((i, j) => {
        const p = arr[j]; if (!p || !p.flavor) return;
        const f = {}; FLAVOR_AXES.forEach((k) => (f[k] = Math.max(0, Math.min(5, Math.round(Number(p.flavor[k]) || 0)))));
        p.flavor = f; if (!STYLES.includes(p.style)) p.style = "Other";
        p.age = p.age ? ageOf(p.age) || null : null;
        if (p.known === false) { p.region = null; p.abv = null; if (p.brand) p.distillery = null; }
        out[i] = p;
      });
    } catch (e) { /* leave nulls */ }
  }
  if (env.DB) {
    const st = env.DB.prepare("INSERT OR REPLACE INTO profiles (qkey, data) VALUES (?, ?)");
    const batch = miss.filter((i) => out[i]).map((i) => st.bind(keys[i], JSON.stringify(out[i])));
    if (batch.length) await env.DB.batch(batch);
  }
  return out;
}
// Community rating from Wine-Searcher users via Apify (s-r~wine-searcher-scraper; works on the free plan). Start a run, then poll.
async function community(env, url, k) {
  if (!env.APIFY_TOKEN) return { error: "no_token" };
  const A = "https://api.apify.com/v2", AH = { authorization: "Bearer " + env.APIFY_TOKEN }, run = url.searchParams.get("run"), name = (url.searchParams.get("name") || "").slice(0, 200);
  if (!run) {
    if (!name) return { error: "no name" };
    const r = await fetch(A + "/acts/s-r~wine-searcher-scraper/runs", { method: "POST", headers: { ...AH, "content-type": "application/json" }, body: JSON.stringify(WS_INPUT(name)) });
    const j = await r.json().catch(() => ({}));
    return j.data ? { run: j.data.id } : { error: "start failed", status: r.status };
  }
  const d = (await (await fetch(A + "/actor-runs/" + encodeURIComponent(run), { headers: AH })).json().catch(() => ({}))).data;
  if (!d) return { error: "run not found" };
  if (d.status === "READY" || d.status === "RUNNING") return { status: "running", secs: Math.round((d.stats && d.stats.runTimeSecs) || 0) };
  let out = { status: "done", found: false };
  if (d.status === "SUCCEEDED") {
    const items = await (await fetch(A + "/datasets/" + d.defaultDatasetId + "/items?clean=1", { headers: AH })).json().catch(() => []);
    const it = Array.isArray(items) ? items[0] : null;
    if (!it) return { status: "failed", reason: "no results" };
    const tk2 = (s) => String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9 ]/g, " ").split(/\s+/).filter((w) => w.length > 1 && !/^(year|years|old|yr|whisky|whiskey|single|malt|the|scotch|bourbon|straight|kentucky)$/.test(w));
    const want = tk2(name), got = tk2(it.title), hit = want.filter((w) => got.indexOf(w) >= 0).length / (want.length || 1);
    const age = (name.match(/\b(\d{1,2})\b/) || [])[1], ageOk = !age || got.indexOf(age) >= 0;
    const rating = Number(it.user_rating), votes = Number(it.user_ratings_count) || 0;
    if (hit >= 0.6 && ageOk && rating > 0) out = { status: "done", found: true, name: it.title || "", rating: Math.round(rating * 100) / 100, votes: votes || null, url: it.url || null };
  } else out = { status: "failed", reason: String(d.statusMessage || "").slice(0, 200) };
  if (k && out.status === "done" && env.DB) {
    await env.DB.prepare("INSERT OR REPLACE INTO community (wkey, source, score, scale, votes, url, checked_at) VALUES (?, 'Wine-Searcher', ?, 5, ?, ?, datetime('now'))").bind(k, out.found ? out.rating : null, out.found ? out.votes : null, out.found ? out.url : null).run();
    if (out.found) await env.DB.prepare("UPDATE wines SET community_rating = ?, wine_url = COALESCE(NULLIF(wine_url, ''), ?), updated_at = datetime('now') WHERE wkey = ?").bind(out.rating, out.url, k).run();
  }
  return out;
}
// ---------------- pass 2: written fields (free Cloudflare text model) ----------------
const OCC = ["Nightcap", "Casual evening", "With food", "Showing off"];
const DRINK = "whiskey";
const EDIT_FIELDS = { region: "text", country: "text", regional_wine_style: "text", distillery: "text", abv: "num", cask: "text" };

// ---------- personal settings: PROFILE variable (JSON), see README ----------
const PROFILE_DEFAULTS = { name: "the user", average: null, loved: 3.8, taste: "", avoid: "", avoid_words: "", region_avg: {}, display_only: "" };
let PROFILE_CACHE = null;
function profile(env) {
  const raw = env.PROFILE;
  if (PROFILE_CACHE && PROFILE_CACHE.raw === raw) return PROFILE_CACHE.p;
  let p = {};
  try { p = raw ? (typeof raw === "string" ? JSON.parse(raw) : raw) : {}; } catch (e) { p = {}; }
  p = Object.assign({}, PROFILE_DEFAULTS, p);
  PROFILE_CACHE = { raw, p };
  return p;
}
function bannedRe(P) { try { return P.avoid_words ? new RegExp("\\b(" + P.avoid_words + ")\\b", "i") : null; } catch (e) { return null; } }
function scaleNote(P) { return P.average ? "their average is " + P.average + "; " + P.loved + "+ means they loved it" : P.loved + "+ means they loved it"; }
function withProfile(page, P, keys, extra) {
  const c = {}; keys.forEach((k) => (c[k] = P[k]));
  return page.replace("<head>", "<head><script>var PROFILE=" + JSON.stringify(c).replace(/</g, "\\x3c") + ";" + (extra || "") + "</script>");
}
// (whiskey has no vintage chart)
function vintageChart(env) { return ""; }
const WRITE_PROMPT = (w, P) => `You write short whiskey cards for ${P.name}. Reply with ONLY a JSON object.
Whiskey: ${[w.winery, w.wine_name, w.vintage ? w.vintage + " year" : ""].filter(Boolean).join(" ")}. Style: ${w.variety || w.style || "unknown"}. Country/region: ${[w.region, w.country].filter(Boolean).join(", ") || "unknown"}.${w.abv ? " ABV: " + w.abv + "%." : ""}
${w.flavor ? "Flavor (0-5): " + Object.entries(w.flavor).map(([k, v]) => k + " " + v).join(", ") + ".\n" : ""}${P.name}'s predicted score: ${w.score}/5. Match the tone: 4.0+ enthusiastic, 3.0-3.9 measured and honest, under 3.0 cautious.
${P.taste ? "Their taste, for context: " + P.taste + "\n" : ""}Peat and smoke are different things; never mix them up.
${P.avoid ? P.avoid + "\n" : ""}JSON keys:
"summary": one punchy verdict, 14 words max,
"drink_advice": 1 sentence on how to drink it (neat, water, rocks),
"tasting_note": 2-3 sentences describing what to expect (not first person),
"pairings": array of 3 short food pairings`;
const WRITE_MODELS = {
  gemma: { id: "@cf/google/gemma-4-26b-a4b-it", extra: { chat_template_kwargs: { enable_thinking: false } } },
  glm: { id: "@cf/zai-org/glm-4.7-flash", extra: { chat_template_kwargs: { enable_thinking: false } } },
  qwen30: { id: "@cf/qwen/qwen3-30b-a3b-fp8", extra: { chat_template_kwargs: { enable_thinking: false } } },
};
async function writeCard(env, w, wm) {
  const t0 = Date.now();
  const m = WRITE_MODELS[wm] || WRITE_MODELS.gemma, P = profile(env), BANNED = bannedRe(P);
  const out = await env.AI.run(m.id, {
    messages: [{ role: "user", content: WRITE_PROMPT(w, P) }], max_tokens: 420, temperature: 0.3, ...m.extra,
  });
  const raw = out?.response ?? out?.choices?.[0]?.message?.content ?? out;
  const j = parseJson(raw);
  if (!j) return { error: "no JSON", raw: String(raw).slice(0, 200), ms: Date.now() - t0 };
  const clean = (s) => (BANNED && BANNED.test(String(s || "")) ? "" : String(s || ""));
  return { ms: Date.now() - t0, model: wm || "gemma", summary: clean(j.summary), drink_now: "Yes", drink_advice: clean(j.drink_advice), tasting_note: clean(j.tasting_note), pairings: (Array.isArray(j.pairings) ? j.pairings : []).map(clean).filter(Boolean).slice(0, 3) };
}
const MENU_PROMPT = `You are reading a bar or restaurant whiskey list (or one page of it). List every whiskey on it, one per line, in this exact format:
producer | wine | vintage | region | grape | glass price | bottle price
Here producer = the brand, wine = the expression (use the brand again if there is none), vintage = the age statement in years (a number like 12, never a calendar year), region = region or country, grape = the style (Bourbon, Rye, Single Malt Scotch...).
Use - for anything not shown. Prices as plain numbers.
List each whiskey once (merge pour and bottle prices). Do not invent whiskeys. Skip wine, beer, cocktails and non-whiskey spirits.
Output only the lines, nothing else.`;
function parseMenuLines(text) {
  const num = (s) => { const m = String(s || "").replace(/,/g, "").match(/\d+(\.\d+)?/); return m ? Number(m[0]) : null; };
  const val = (s) => { s = String(s || "").trim(); return !s || s === "-" || /^(n\/a|null|none)$/i.test(s) ? null : s; };
  const out = [];
  for (const line of String(text || "").split(/\r?\n/)) {
    if (line.indexOf("|") < 0) continue;
    const c = line.replace(/^[\s*\-\d.)]+(?=\S)/, "").split("|");
    if (c.length < 3 || /^\s*producer\s*$/i.test(c[0])) continue;
    const v = num(c[2]);
    const it = { producer: val(c[0]), wine: val(c[1]), vintage: v && v > 0 && v < 100 ? v : null, region: val(c[3]), grape: val(c[4]), price_glass: num(val(c[5])), price_bottle: num(val(c[6])) };
    if (it.producer || it.wine) out.push(it);
  }
  return out;
}
async function readMenu(env, modelKey, imageUrl) {
  const m = MODELS[modelKey] || MODELS[DEFAULT_MODEL];
  const t0 = Date.now();
  const out = await env.AI.run(m.id, {
    messages: [{ role: "user", content: [{ type: "text", text: MENU_PROMPT }, { type: "image_url", image_url: { url: imageUrl } }] }],
    max_tokens: 2500, temperature: 0, ...m.extra,
  });
  const raw = out?.response ?? out?.choices?.[0]?.message?.content ?? out;
  let items = parseMenuLines(typeof raw === "string" ? raw : "");
  if (!items.length) { const j = parseJson(raw); items = j && Array.isArray(j.items) ? j.items : []; }
  items = items.length ? items.slice(0, 80) : null;
  return { model: modelKey, ms: Date.now() - t0, items, raw: items ? undefined : String(typeof raw === "string" ? raw : JSON.stringify(raw)).slice(0, 300) };
}

const SNAP_PROMPT = `Look at this photo. It is either ONE whiskey bottle, SEVERAL bottles (a bar or store shelf, a table), or a whiskey LIST (bar or restaurant menu, store web page, screenshot).
First line, exactly one of: KIND: label   or   KIND: bottles   or   KIND: list
Then one line per whiskey, in this exact format:
producer | wine | vintage | region | grape | glass price | bottle price | other text
- producer: the brand on the bottle (e.g. "Nikka", "Laphroaig"). wine: the expression (e.g. "From the Barrel", "Quarter Cask"); use the brand again if the bottle is just the brand plus an age.
- vintage: the age statement in years (a number like 12), never a calendar year. region: region or country. grape: the style (Bourbon, Rye, Single Malt Scotch...).
- Prices as plain numbers (lists only). other text: other prominent words (abv like 46%, cask, finish, batch, "cask strength"), comma separated.
Use - for anything not shown. Do not guess or invent. For lists: each whiskey once (merge pour and bottle prices); skip wine, beer, cocktails and non-whiskey spirits.
Output only these lines.`;
async function readSnap(env, modelKey, imageUrl) {
  const m = MODELS[modelKey] || MODELS[DEFAULT_MODEL];
  const t0 = Date.now();
  const out = await env.AI.run(m.id, {
    messages: [{ role: "user", content: [{ type: "text", text: SNAP_PROMPT }, { type: "image_url", image_url: { url: imageUrl } }] }],
    max_tokens: 2500, temperature: 0, ...m.extra,
  });
  const raw = out?.response ?? out?.choices?.[0]?.message?.content ?? out;
  const text = typeof raw === "string" ? raw : "";
  const km = text.match(/KIND:\s*(label|bottles|list)/i);
  const items = parseMenuLines(text).slice(0, 80);
  for (const line of text.split(/\r?\n/)) { // attach "other text" (8th column) for label matching
    const c = line.split("|"); if (c.length >= 8) { const it = items.find((x) => x.producer && c[0].indexOf(x.producer) >= 0); if (it) it.other_text = c[7].trim() === "-" ? null : c[7].trim(); }
  }
  const kind = km ? km[1].toLowerCase() : (items.length > 1 ? "list" : "label");
  return { model: modelKey, ms: Date.now() - t0, kind, items: items.length ? items : null, raw: items.length ? undefined : text.slice(0, 300) };
}

// ---- Optional (CHAT_COPY=1): keep JSON copies of the list in R2 (cache/wine_list.json + cache/cellar.json) for outside tools ----
async function dbSnapshot(env) {
  if (env.CHAT_COPY !== "1") return { skipped: "CHAT_COPY is off" };
  const w = (await env.DB.prepare("SELECT " + WCOLS.join(", ") + " FROM wines ORDER BY (your_rating IS NULL), your_rating DESC, id").all()).results;
  const rows = (await env.DB.prepare("SELECT * FROM cellar ORDER BY id").all()).results, m = new Map();
  for (const x of rows) {
    let e = m.get(x.wkey);
    if (!e) { e = {}; CCOLS.forEach((k) => (e[k] = x[k])); e.cellar_count = 0; e.locations = {}; m.set(x.wkey, e); }
    e.cellar_count += x.bottles; e.locations[x.location || "Cellar"] = (e.locations[x.location || "Cellar"] || 0) + x.bottles;
  }
  const meta = { httpMetadata: { contentType: "application/json", cacheControl: new Date().toISOString() } };
  await env.IMAGES.put("cache/wine_list.json", JSON.stringify(w), meta);
  await env.IMAGES.put("cache/cellar.json", JSON.stringify([...m.values()]), meta);
  return { wines: w.length, cellar: m.size };
}
// ---- Weekly backup (all tables to R2, keep newest 12) ----
async function dbBackup(env) {
  const out = { at: new Date().toISOString(), tables: {} };
  for (const t of ["wines", "cellar", "cellar_log", "wishlist", "critics", "photos", "deep", "scans", "profiles", "community", "smoker_sessions"]) out.tables[t] = (await env.DB.prepare("SELECT * FROM " + t).all()).results;
  // The random part keeps backup names unguessable, even if someone makes the bucket public.
  const day = "backups/dram-" + out.at.slice(0, 10), key = day + "-" + crypto.randomUUID() + ".json";
  const keys = (await env.IMAGES.list({ prefix: "backups/dram-" })).objects.map((o) => o.key);
  await env.IMAGES.put(key, JSON.stringify(out), { httpMetadata: { contentType: "application/json" } });
  const old = keys.filter((k) => k.startsWith(day)).concat(keys.filter((k) => !k.startsWith(day)).sort().reverse().slice(11)); // replace today's earlier one; keep newest 12
  for (const k of old) await env.IMAGES.delete(k);
  return { saved: key, rows: Object.fromEntries(Object.entries(out.tables).map(([k, v]) => [k, v.length])), removed: old.length };
}
// ---- Go deeper: Claude (Anthropic API) with web search ----
async function deepDive(env, b) {
  const w = b.wine || {}, P = profile(env);
  const prompt = "You are a whiskey expert helping " + P.name + ", who rates whiskey on a 1-5 scale (" + scaleNote(P) + ").\n" +
    "Identify this whiskey precisely and research it on the web. Quick scan read: brand \"" + (w.winery || "") + "\", expression \"" + (w.wine_name || "") + "\", age " + (w.vintage ? w.vintage + " years" : "none stated") + ", region \"" + (w.region || "") + "\", style \"" + (w.grape || "") + "\"." +
    (b.image ? " A photo of the label is attached; trust the photo over the quick scan." : "") +
    "\n" + P.name + "'s context: " + String(b.ctx || "").slice(0, 2500) +
    "\nFind the exact bottling, the distillery, cask and production notes, community ratings (Whiskybase out of 100, Distiller), critic scores (name the critic or publication, e.g. Whisky Advocate, Breaking Bourbon), typical US retail price, and how peaty versus smoky it is (different things). Then reply with ONLY a JSON object (no markdown, no prose outside it) with keys: " +
    "winery (the brand), wine_name (the expression), vintage (age in years as a number, or null), region, country, grape (the style), corrected (true if the quick scan above got the brand, expression or age wrong), summary (2-3 sentences), producer (1-2 sentences about the distillery), vintage_notes (1 sentence on cask and production), tasting_note (1-2 sentences), critics (array of {source, score}), price_usd (short range string), drinking_window (how long an opened bottle stays at its best, short), pairings (array of 3-5 short strings), verdict (1-2 sentences on whether " + P.name + " will like it, based on their context), confidence (\"high\", \"medium\" or \"low\").";
  const content = [];
  if (b.image && /^data:image\/(jpeg|png|webp);base64,/.test(b.image)) { const m = b.image.match(/^data:(image\/[a-z]+);base64,(.*)$/); content.push({ type: "image", source: { type: "base64", media_type: m[1], data: m[2] } }); }
  content.push({ type: "text", text: prompt });
  const tools = [[{ type: "web_search_20260318", name: "web_search", max_uses: 5, allowed_callers: ["direct"] }], [{ type: "web_search_20250305", name: "web_search", max_uses: 5 }]];
  let r, j, err = "";
  for (const t of tools) {
    r = await fetch("https://api.anthropic.com/v1/messages", { method: "POST", headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" }, body: JSON.stringify({ model: "claude-sonnet-5-5", max_tokens: 3000, tools: t, messages: [{ role: "user", content }] }) });
    j = await r.json().catch(() => ({}));
    if (r.ok) break;
    err = (j.error && j.error.message) || ("HTTP " + r.status);
    if (r.status !== 400) break;
  }
  if (!r.ok) return { error: err.slice(0, 300) };
  const blocks = j.content || [], text = blocks.filter((x) => x.type === "text").map((x) => x.text).join("\n"), sources = [];
  for (const x of blocks) if (x.type === "web_search_tool_result" && Array.isArray(x.content)) for (const s of x.content) if (s.url && sources.length < 8 && !sources.some((q) => q.url === s.url)) sources.push({ title: s.title || s.url, url: s.url });
  const a = text.indexOf("{"), z = text.lastIndexOf("}");
  let res = null; try { res = JSON.parse(text.slice(a, z + 1)); } catch (_) {}
  if (!res) return { error: "Couldn't read Claude's answer", raw: text.slice(0, 300) };
  res.sources = sources; res.model = j.model || "claude";
  return res;
}

// ---- D1 database (Winer's own wine list + cellar) ----
function nrm(s) { return String(s || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().replace(/&/g, " and ").replace(/[^a-z0-9]+/g, " ").trim(); }
function wk(w, n, v) { return nrm(w) + "|" + nrm(n) + "|" + (v || ""); }
const WCOLS = ["winery", "wine_name", "vintage", "country", "region", "regional_wine_style", "wine_type", "your_rating", "community_rating", "drinking_window", "wine_url", "wine_image", "your_notes", "scan_date", "scan_location", "distillery", "abv", "cask", "flavor", "serve"];
const CCOLS = ["winery", "wine_name", "vintage", "country", "region", "regional_wine_style", "wine_type", "community_rating", "community_ratings_count", "wine_url", "distillery", "abv", "flavor"];

// (whiskey: no Vivino tasting notes)
async function tasteTables() {}
async function vivWid() { return null; }
async function vivTaste() { return null; }
async function tasteFill() { return { off: true }; }
async function latestWine(env, k) { return await env.DB.prepare("SELECT id, source, your_notes FROM wines WHERE wkey = ? ORDER BY id DESC LIMIT 1").bind(k).first(); }
async function dbRoute(env, p, request) {
  const DB = env.DB, nc = { "content-type": "application/json", "cache-control": "no-cache" };
  const body = request.method === "POST" ? await request.json().catch(() => ({})) : {};
  if (p === "/cache") {
    const r = await DB.prepare("SELECT id, wkey, " + WCOLS.join(", ") + ", rated_at, created_at, updated_at, source FROM wines ORDER BY id").all();
    return new Response(JSON.stringify(r.results), { headers: nc });
  }
  if (p === "/cellar") {
    const r = await DB.prepare("SELECT * FROM cellar ORDER BY id").all(), m = new Map();
    for (const x of r.results) {
      let e = m.get(x.wkey);
      if (!e) { e = { wkey: x.wkey, cellar_count: 0, locs: {}, srcs: [] }; CCOLS.forEach((k) => (e[k] = x[k])); m.set(x.wkey, e); }
      e.cellar_count += x.bottles; e.locs[x.location || ""] = (e.locs[x.location || ""] || 0) + x.bottles;
      try { JSON.parse(x.received_from || "[]").forEach((s) => { if (e.srcs.indexOf(s) < 0) e.srcs.push(s); }); } catch (_) {}
    }
    return new Response(JSON.stringify([...m.values()]), { headers: nc });
  }
  if (p === "/api/tastes") {
    if (!vivinoOn(env)) return json({ v: {}, t: {}, off: true });
    try { const a = await DB.prepare("SELECT vid, wid FROM vmap WHERE wid > 0").all(), b = await DB.prepare("SELECT wid, data FROM vtaste WHERE data IS NOT NULL").all(); const v = {}; a.results.forEach((r) => (v[r.vid] = r.wid));
      return new Response('{"v":' + JSON.stringify(v) + ',"t":{' + b.results.map((r) => '"' + r.wid + '":' + r.data).join(",") + "}}", { headers: nc }); } catch (e) { return json({ v: {}, t: {} }); }
  }
  if (p === "/api/taste") { if (!vivinoOn(env)) return json({ wid: null, off: true }); await tasteTables(DB); try { const wid = await vivWid(DB, new URL(request.url).searchParams.get("url")); if (!wid) return json({ wid: null }); return json({ wid, t: await vivTaste(DB, wid, false) }); } catch (e) { return json({ error: String(e.message || e) }); } }
  if (p === "/api/tastes/fill") return !vivinoOn(env) ? json({ off: true }) : json(await tasteFill(env, Math.max(1, Math.min(20, Number(body.n) || 8))));
  if (p === "/api/backup") return json(await dbBackup(env));
  if (p === "/api/snapshot") return json(await dbSnapshot(env));
  if (p === "/api/backups") { const l = await env.IMAGES.list({ prefix: "backups/dram-" }); return json({ list: l.objects.map((o) => ({ key: o.key, size: o.size })) }); }
  if (p === "/api/photo" && body.image) {
    const m = String(body.image).match(/^data:image\/(jpeg|png|webp);base64,(.*)$/);
    if (!m) return json({ error: "bad image" }, 400);
    const id = crypto.randomUUID(), bin = Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0));
    await env.IMAGES.put("photos/" + id + ".jpg", bin, { httpMetadata: { contentType: "image/" + m[1] } });
    await DB.prepare("INSERT INTO photos(id, wkey) VALUES (?, ?)").bind(id, body.k || null).run();
    return json({ ok: true, id });
  }
  if (p === "/api/photolink" && body.id) { await DB.prepare("UPDATE photos SET wkey = ? WHERE id = ?").bind(body.k || null, body.id).run(); return json({ ok: true }); }
  if (p === "/api/photos") { const r = await DB.prepare("SELECT id, wkey FROM photos WHERE wkey IS NOT NULL ORDER BY created_at").all(); const m = {}; r.results.forEach((x) => (m[x.wkey] = x.id)); return json({ map: m }); }
  if (p === "/photo") {
    const id = new URL(request.url).searchParams.get("id") || "";
    if (!/^[0-9a-f-]{36}$/.test(id)) return json({ error: "bad id" }, 400);
    const o = await env.IMAGES.get("photos/" + id + ".jpg");
    if (!o) return new Response("Not found", { status: 404 });
    return new Response(o.body, { headers: { "content-type": (o.httpMetadata && o.httpMetadata.contentType) || "image/jpeg", "cache-control": "private, max-age=31536000, immutable" } });
  }
  if (p === "/api/deep") {
    if (request.method !== "POST") {
      const r = await DB.prepare("SELECT data, at FROM deep WHERE wkey = ?").bind(new URL(request.url).searchParams.get("wk") || "").first();
      return json(r ? Object.assign(JSON.parse(r.data), { at: r.at }) : { none: true });
    }
    if (!body.k) return json({ error: "no wine" }, 400);
    if (!body.force) { const r = await DB.prepare("SELECT data, at FROM deep WHERE wkey = ?").bind(body.k).first(); if (r) return json(Object.assign(JSON.parse(r.data), { at: r.at })); }
    if (!env.ANTHROPIC_API_KEY) return json({ error: "no_key" });
    const res = await deepDive(env, body);
    if (res.error) return json(res);
    const at = new Date().toISOString();
    await DB.prepare("INSERT OR REPLACE INTO deep(wkey, data, at) VALUES (?,?,?)").bind(body.k, JSON.stringify(res), at).run();
    return json(Object.assign(res, { at }));
  }
  if (p === "/api/rate" && body.k) {
    const rv = Number(body.rating);
    if (!(rv >= 1 && rv <= 5)) return json({ error: "rating must be 1-5" }, 400);
    body.rating = Math.round(rv * 10) / 10;
    const row = await latestWine(env, body.k), at = new Date(body.at || Date.now()).toISOString(), note = String(body.note || "");
    if (row) {
      if (body.noteSet || note) await DB.prepare("UPDATE wines SET your_rating = ?, rated_at = ?, your_notes = ?, updated_at = datetime('now') WHERE id = ?").bind(body.rating, at, note, row.id).run();
      else await DB.prepare("UPDATE wines SET your_rating = ?, rated_at = ?, updated_at = datetime('now') WHERE id = ?").bind(body.rating, at, row.id).run();
    } else {
      await DB.prepare("INSERT INTO wines(wkey, winery, wine_name, vintage, country, region, regional_wine_style, wine_type, your_rating, your_notes, scan_date, rated_at, source, distillery, abv, cask, flavor) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'app',?,?,?,?)")
        .bind(body.k, body.winery || "", body.wine_name || "", body.vintage || null, body.country || "", body.region || "", body.style || "", body.wine_type || "", body.rating, note, at.slice(0, 10), at, body.distillery || null, Number(body.abv) > 0 ? Number(body.abv) : null, body.cask || null, typeof body.flavor === "string" ? body.flavor.slice(0, 400) : null).run();
    }
    return json({ ok: true });
  }
  if (p === "/api/unrate" && body.k) {
    const row = await latestWine(env, body.k);
    if (row && row.source === "app" && !row.your_notes) await DB.prepare("DELETE FROM wines WHERE id = ?").bind(row.id).run();
    else if (row) await DB.prepare("UPDATE wines SET your_rating = NULL, rated_at = NULL, updated_at = datetime('now') WHERE id = ?").bind(row.id).run();
    return json({ ok: true });
  }
  if (p === "/api/note" && body.k) {
    const row = await latestWine(env, body.k), t = String(body.t || "");
    if (row) await DB.prepare("UPDATE wines SET your_notes = ?, updated_at = datetime('now') WHERE id = ?").bind(t, row.id).run();
    else if (t && body.winery) await DB.prepare("INSERT INTO wines(wkey, winery, wine_name, vintage, your_notes, scan_date, source) VALUES (?,?,?,?,?,?,'app')").bind(body.k, body.winery, body.wine_name || "", body.vintage || null, t, new Date().toISOString().slice(0, 10)).run();
    return json({ ok: true });
  }
  if (p === "/api/cellar" && body.k) {
    const keys = [body.k].concat(body.rep || []).filter((x, i, a) => x && a.indexOf(x) === i), e = body.entry || {}, st = [];
    st.push(DB.prepare("DELETE FROM cellar WHERE wkey IN (" + keys.map(() => "?").join(",") + ")").bind(...keys));
    const src = JSON.stringify(body.srcs || []);
    for (const [loc, n] of Object.entries(body.locs || {})) if (Number(n) > 0)
      st.push(DB.prepare("INSERT INTO cellar(wkey," + CCOLS.join(",") + ",location,bottles,received_from) VALUES (?" + ",?".repeat(CCOLS.length) + ",?,?,?)").bind(body.k, ...CCOLS.map((c) => (e[c] === undefined ? null : e[c])), loc, Number(n), src));
    for (const l of body.log || []) st.push(DB.prepare("INSERT INTO cellar_log(at, action, bottles, from_loc, to_loc, received_from, wkey, winery, wine_name, vintage) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(new Date(l.t || Date.now()).toISOString(), l.act || "", l.n || 0, l.from == null ? null : l.from, l.to == null ? null : l.to, l.src || null, body.k, e.winery || "", e.wine_name || "", e.vintage || null));
    await DB.batch(st);
    return json({ ok: true });
  }
  if (p === "/api/clog") {
    const st = (body.list || []).map((l) => DB.prepare("INSERT INTO cellar_log(at, action, bottles, from_loc, to_loc, received_from, wkey, winery, wine_name, vintage) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(new Date(l.t || Date.now()).toISOString(), l.act || "", l.n || 0, l.from == null ? null : l.from, l.to == null ? null : l.to, l.src || null, wk(l.winery, l.wine_name, l.vintage), l.winery || "", l.wine_name || "", l.vintage || null));
    if (st.length) await DB.batch(st);
    return json({ ok: true });
  }
  if (p === "/api/wish") {
    if (request.method === "POST") {
      const st = [];
      if (body.remove) st.push(DB.prepare("DELETE FROM wishlist WHERE wkey = ?").bind(String(body.remove)));
      for (const w of body.add ? [body.add] : body.list || []) if (w && w.k) st.push(DB.prepare("INSERT OR REPLACE INTO wishlist(wkey, winery, wine_name, vintage, region, score, prev, price, added_at) VALUES (?,?,?,?,?,?,?,?,?)").bind(w.k, w.winery || "", w.wine_name || "", w.vintage || null, w.region || "", w.score == null ? null : w.score, w.prev ? 1 : 0, w.price == null ? null : w.price, new Date(w.at || Date.now()).toISOString()));
      if (st.length) await DB.batch(st);
      return json({ ok: true });
    }
    const r = await DB.prepare("SELECT * FROM wishlist ORDER BY added_at DESC").all();
    return json({ list: r.results.map((w) => ({ k: w.wkey, winery: w.winery, wine_name: w.wine_name, vintage: w.vintage, region: w.region, score: w.score, prev: !!w.prev, price: w.price, at: Date.parse(w.added_at) || Date.now() })) });
  }
  if (p === "/api/scans") { // Scanned: wines read off list/menu/shelf photos (table made 2026-12-10); times = days seen
    if (request.method !== "POST") {
      try { const r = await DB.prepare("SELECT * FROM scans ORDER BY last_seen DESC, wkey").all();
        return json({ list: r.results.map((x) => { let it = null; try { it = JSON.parse(x.item || "null"); } catch (_) {} return { k: x.wkey, item: it, price_glass: x.price_glass, price_bottle: x.price_bottle, first_seen: x.first_seen, last_seen: x.last_seen, times: x.times }; }) });
      } catch (e) { return json({ list: [] }); }
    }
    if (body.action === "remove") { if (body.k) await DB.prepare("DELETE FROM scans WHERE wkey = ?").bind(String(body.k)).run(); return json({ ok: true }); }
    const day = /^\d{4}-\d{2}-\d{2}$/.test(String(body.day || "")) ? String(body.day) : new Date().toISOString().slice(0, 10), seen = new Set(), st = [];
    const num = (x) => (Number(x) > 0 ? Number(x) : null);
    for (const r of (Array.isArray(body.items) ? body.items : []).slice(0, 120)) {
      if (!r || typeof r !== "object" || !(r.producer || r.wine)) continue;
      const v = num(r.vintage), k = wk(r.producer, r.wine, v || ""); if (seen.has(k)) continue; seen.add(k);
      let item = JSON.stringify(r); if (item.length > 6000) item = null;
      st.push(DB.prepare("INSERT INTO scans (wkey, winery, wine_name, vintage, item, price_glass, price_bottle, first_seen, last_seen, times) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1) ON CONFLICT(wkey) DO UPDATE SET item = COALESCE(excluded.item, scans.item), price_glass = COALESCE(excluded.price_glass, scans.price_glass), price_bottle = COALESCE(excluded.price_bottle, scans.price_bottle), times = scans.times + (CASE WHEN scans.last_seen = excluded.last_seen THEN 0 ELSE 1 END), last_seen = excluded.last_seen")
        .bind(k, String(r.producer || "").slice(0, 200), String(r.wine || "").slice(0, 200), v, item, num(r.price_glass), num(r.price_bottle), day, day));
    }
    if (st.length) await DB.batch(st);
    return json({ ok: true, saved: st.length });
  }
  if (p === "/api/crit") {
    if (request.method === "POST" && body.k) {
      await DB.prepare("INSERT OR REPLACE INTO critics(wkey, data, checked_at) VALUES (?,?,?)").bind(body.k, JSON.stringify(body.v || null), new Date(body.t || Date.now()).toISOString()).run();
      return json({ ok: true });
    }
    const r = await DB.prepare("SELECT * FROM critics").all();
    return json({ list: r.results.map((x) => ({ k: x.wkey, t: Date.parse(x.checked_at) || 0, v: JSON.parse(x.data || "null") })) });
  }
  if (p === "/api/dish" && request.method === "POST") { // what goes with this dish: fit 1-5 for each bottle on a list
    const dish = String(body.dish || "").trim().slice(0, 200), items = (Array.isArray(body.items) ? body.items : []).slice(0, 40);
    if (!dish || !items.length) return json({ fits: [] });
    const P = profile(env), m = WRITE_MODELS.gemma;
    const prompt = P.name + " is eating: \"" + dish + "\". Rate how well each " + DRINK + " below goes with that dish, 1-5 (5 = great pairing), with a reason of 10 words max." + (P.avoid ? " " + P.avoid : "") +
      "\nReply with ONLY a JSON array, same order and same length: [{\"fit\":4,\"why\":\"...\"}]\n" + items.map((x, i) => (i + 1) + ". " + String(x.label || "").slice(0, 120) + (x.style ? " (" + String(x.style).slice(0, 80) + ")" : "")).join("\n");
    try {
      const r = await env.AI.run(m.id, { messages: [{ role: "user", content: prompt }], max_tokens: 60 * items.length + 120, temperature: 0, ...m.extra });
      const raw = String(r?.response ?? r?.choices?.[0]?.message?.content ?? "").replace(/<think>[\s\S]*?<\/think>/g, "");
      let a = []; const am = raw.match(/\[[\s\S]*\]/); try { a = am ? JSON.parse(am[0]) : []; } catch (_) {}
      return json({ fits: items.map((_, i) => { const x = a[i] || {}, f = Math.round(Number(x.fit)); return { fit: f >= 1 && f <= 5 ? f : null, why: String(x.why || "").slice(0, 120) }; }) });
    } catch (e) { return json({ fits: [], error: String(e.message || e).slice(0, 200) }); }
  }
  if (p === "/api/field" && request.method === "POST") { // edit one detail (region, country, style...) on every row of a bottle
    const f = String(body.field || ""), kind = EDIT_FIELDS[f];
    if (!kind || !body.k) return json({ error: "bad field" }, 400);
    let v = body.value;
    if (kind === "num") { v = v === "" || v == null ? null : Math.round(Number(v) * 10) / 10; if (v != null && !(v > 0 && v < 100)) return json({ error: "bad value" }, 400); }
    else v = String(v == null ? "" : v).trim().slice(0, 80);
    const keys = [String(body.k)].concat(Array.isArray(body.rep) ? body.rep.map(String) : []).slice(0, 10);
    let n = 0;
    for (const k of keys) {
      n += (await DB.prepare("UPDATE wines SET " + f + " = ?, updated_at = datetime('now') WHERE wkey = ?").bind(v, k).run()).meta.changes || 0;
      if (CCOLS.includes(f)) n += (await DB.prepare("UPDATE cellar SET " + f + " = ?, updated_at = datetime('now') WHERE wkey = ?").bind(v, k).run()).meta.changes || 0;
    }
    return json({ ok: true, updated: n });
  }
  if (p === "/api/profile" && request.method === "POST") return json({ items: await profiles(env, body.items) });
  if (p === "/api/community") { // community score (Wine-Searcher users): POST ?name=… to start, then ?run=… to poll; GET returns saved scores
    if (request.method !== "POST") { try { const r = await DB.prepare("SELECT * FROM community").all(); return json({ list: r.results }); } catch (e) { return json({ list: [] }); } }
    const u = new URL(request.url); return json(await community(env, u, u.searchParams.get("k") || ""));
  }
  if (p === "/api/smoker") { // smoker sessions (cherrywood etc.)
    if (request.method !== "POST") { try { const r = await DB.prepare("SELECT * FROM smoker_sessions ORDER BY id").all(); return json({ list: r.results }); } catch (e) { return json({ list: [] }); } }
    if (!body.wkey) return json({ error: "no whiskey" }, 400);
    const r = await DB.prepare("INSERT INTO smoker_sessions (wkey, wood, seconds, rating_before, rating_after, result, notes) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(String(body.wkey), body.wood || null, body.seconds ? Number(body.seconds) : null, body.rating_before ?? null, body.rating_after ?? null, body.result || null, body.notes ? String(body.notes).slice(0, 1000) : null).run();
    return json({ id: r.meta.last_row_id });
  }
  return json({ error: "unknown route" }, 404);
}

// Paid lookups, backups and anything that writes must be POST, so a link or image on another site can't trigger them.
const POST_ONLY = ["/critics", "/api/taste", "/api/tastes/fill", "/api/backup", "/api/snapshot", "/api/community"];
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });
const html = (h) => new Response(h, { headers: { "content-type": "text/html;charset=utf-8" } });

// ---- Wine-Searcher via Apify (s-r~wine-searcher-scraper): one wine or spirit by name, no offers ----
const WS_INPUT = (name) => ({ wines: [name], country: "US", include_offers: false, include_vintages: false, max_wines: 1 });
function wsCritics(it) {
  if (!it) return [];
  const out = (Array.isArray(it.critic_reviews) ? it.critic_reviews : []).map((c) => {
    const s = Number(c && c.score), b = Number(c && c.best) || 100;
    return { a: String((c && c.critic) || "").trim(), s: s > 0 ? Math.round((s / b) * 100) : 0 };
  }).filter((c) => c.a && c.s && !/cellartracker|vivino/i.test(c.a));
  if (!out.length && Number(it.critic_score) > 0) out.push({ a: "Wine-Searcher critic average", s: Math.round(Number(it.critic_score)) });
  return out;
}
export default {
  async scheduled(event, env, ctx) { setUA(env); ctx.waitUntil((async () => { await dbSnapshot(env); if (new Date().getUTCDay() === 0) await dbBackup(env); if (vivinoOn(env)) await tasteFill(env, 10).catch(() => {}); })()); },
  async fetch(request, env) { setUA(env); return withSec(await handle(request, env)); },
};
async function handle(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/manifest.webmanifest") return new Response(JSON.stringify({ name: "The Dram Room", short_name: "Dram Room", description: "Sip deliberately.", start_url: "/", scope: "/", display: "standalone", orientation: "portrait", background_color: "#17120d", theme_color: "#17120d", icons: [{ src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any maskable" }, { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any maskable" }] }), { headers: { "content-type": "application/manifest+json" } });
    if (url.pathname === "/icon-192.png" || url.pathname === "/icon-512.png") return new Response(Uint8Array.from(atob(url.pathname === "/icon-192.png" ? ICON192 : ICON512), (c) => c.charCodeAt(0)), { headers: { "content-type": "image/png", "cache-control": "public, max-age=604800" } });
    if (url.pathname === "/sw.js") return new Response(SW_JS, { headers: { "content-type": "application/javascript", "cache-control": "no-cache" } });
    if (!(await who(request, env))) return new Response("Locked. Sign in through Cloudflare Access. (Owner: ACCESS_TEAM, ACCESS_AUD and ALLOWED_EMAIL must all be set.)", { status: 403 });
    if (!fromThisSite(request, url)) return json({ error: "cross-site request refused" }, 403);
    const p = url.pathname;
    if (POST_ONLY.includes(p) && request.method !== "POST") return json({ error: "use POST" }, 405);
    try {
      if (p === "/" || p === "/app") return html(withProfile(APP_HTML, profile(env), ["misses", "display_only"], vintageChart(env)));
      if (env.DB && (p === "/cache" || p === "/cellar" || p === "/photo" || p.startsWith("/api/"))) { const res = await dbRoute(env, p, request); if (request.method === "POST" && /^\/api\/(rate|unrate|note|cellar)$/.test(p)) await dbSnapshot(env).catch(() => {}); return res; }
      if (p === "/snap" && request.method === "POST") {
        const body = await request.json();
        return json(await readSnap(env, body.model, body.image));
      }
      if (p === "/parse" && request.method === "POST") {
        const b = await request.json().catch(() => ({}));
        const text = String(b.text || "").slice(0, 200);
        if (!text) return json({ error: "no text" }, 400);
        const prompt = 'Parse this whiskey description into JSON with keys "producer", "wine", "vintage", "region", "grape". "producer" is the brand (use its usual full name), "wine" is the expression without the brand or age (use the brand again if there is none), "vintage" is the age statement in years as a number or null (never a calendar year), "region" is the region or country and "grape" is the style (e.g. Bourbon, Rye, Single Malt Scotch), your best knowledge or "". Reply with the JSON object only.\nText: ' + text;
        try {
          const r = await env.AI.run("@cf/meta/llama-3.3-70b-instruct-fp8-fast", { messages: [{ role: "user", content: prompt }], max_tokens: 200, temperature: 0 });
          let j = r && r.response;
          if (typeof j === "string") { const m = j.match(/\{[\s\S]*\}/); j = m ? JSON.parse(m[0]) : null; }
          return json(j ? { item: j } : { error: "unparsed" });
        } catch (e) { return json({ error: String(e) }); }
      }
      if (p === "/menu" && request.method === "POST") {
        const body = await request.json();
        return json(await readMenu(env, body.model, body.image));
      }
      if (p === "/read" && request.method === "POST") {
        const body = await request.json(); // { image: dataURI or https URL, model }
        return json(await readLabel(env, body.model, body.image));
      }
      if (p === "/img") { // image pass-through (CORS) for list photos; extra hosts via IMG_HOSTS
        const u = new URL(url.searchParams.get("url"));
        const hosts = ["images.vivino.com"].concat(String(env.IMG_HOSTS || "").split(",").map((s) => s.trim()).filter(Boolean));
        if (u.protocol !== "https:" || !hosts.includes(u.hostname)) return json({ error: "host not allowed" }, 400);
        // Label photos from an upload address that shares this app's storage: read them straight from the bucket
        // (Cloudflare won't let one workers.dev app fetch another's address).
        const lk = u.hostname !== "images.vivino.com" && /^\/image\/(wine-labels\/[\w.-]+)$/.exec(u.pathname);
        const imgType = (ct) => { ct = String(ct || "").split(";")[0].trim().toLowerCase(); return /^image\/(jpeg|png|webp|gif|avif)$/.test(ct) ? ct : null; };
        if (lk) { const o = await env.IMAGES.get(lk[1]); if (o) return new Response(o.body, { headers: { "content-type": imgType(o.httpMetadata && o.httpMetadata.contentType) || "image/jpeg", "cache-control": "private, max-age=86400" } }); }
        const r = await fetch(u.toString());
        let fin = null; try { fin = new URL(r.url || u.toString()); } catch (_) {}
        // Always send it as a plain photo type, so a web page can never run here even if a listed site sends one.
        const ct = imgType(r.headers.get("content-type")) || "image/jpeg";
        const why = !r.ok ? "status " + r.status : !fin || fin.protocol !== "https:" || !hosts.includes(fin.hostname) ? "redirected off the allowed sites" : /svg|html|xml|javascript/i.test(r.headers.get("content-type") || "") ? "not a photo" : "";
        if (why) { try { r.body && r.body.cancel(); } catch (_) {} return new Response("Not an image: " + why, { status: 415 }); }
        return new Response(r.body, { headers: { "content-type": ct, "cache-control": "private, max-age=86400" } });
      }
      if (p === "/critics") { // expert scores via Apify Wine-Searcher scraper (s-r~wine-searcher-scraper, ~5-10s, works on the free Apify plan), started then polled
        if (!env.APIFY_TOKEN) return json({ error: "no_token" });
        const A = "https://api.apify.com/v2", AH = { authorization: "Bearer " + env.APIFY_TOKEN };
        const run = url.searchParams.get("run");
        if (!run) {
          const name = (url.searchParams.get("name") || "").slice(0, 200);
          if (!name) return json({ error: "no name" }, 400);
          const r = await fetch(A + "/acts/s-r~wine-searcher-scraper/runs", { method: "POST", headers: { ...AH, "content-type": "application/json" }, body: JSON.stringify(WS_INPUT(name)) });
          const j = await r.json().catch(() => ({}));
          return j.data ? json({ run: j.data.id }) : json({ error: "start failed", status: r.status });
        }
        const r = await fetch(A + "/actor-runs/" + encodeURIComponent(run), { headers: AH });
        const d = (await r.json().catch(() => ({}))).data;
        if (!d) return json({ error: "run not found" });
        if (d.status === "READY" || d.status === "RUNNING") return json({ status: "running", secs: Math.round((d.stats && d.stats.runTimeSecs) || 0) });
        if (d.status !== "SUCCEEDED") return json({ status: "failed", reason: String(d.statusMessage || "").slice(0, 200) });
        const items = await (await fetch(A + "/datasets/" + d.defaultDatasetId + "/items?clean=1", { headers: AH })).json().catch(() => []);
        const it = Array.isArray(items) ? items[0] : null;
        const critics = wsCritics(it);
        if (!critics.length) return json({ status: "done", found: false });
        return json({ status: "done", found: true, name: it.title, vintage: it.vintage, critics, url: it.url });
      }
      if (p === "/vivino") return json({ found: false, off: true });
      if (p === "/trynext" && request.method === "POST") {
        const b = await request.json().catch(() => ({}));
        const TRY_MODELS = [{ id: "@cf/openai/gpt-oss-120b", extra: { reasoning_effort: "low" }, max: 1800 }, { id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast", extra: {}, max: 400 }];
        const ms = b.model ? [(MODELS[b.model] || WRITE_MODELS[b.model] || { id: b.model, extra: {}, max: 1800 })] : TRY_MODELS;
        const P = profile(env);
        const prompt = "You are a whiskey expert helping " + P.name + " decide what to try next. Their ratings use a 1-5 scale; " + scaleNote(P) + ".\n" + String(b.ctx || "").slice(0, 3500) + "\nSuggest 4 specific bottles to try next within this selection that they have NOT had yet and that a US bar or store is likely to have. Do not suggest any bottle or distillery listed above as already had. Base each on what they rate highly; avoid styles they rate low; keep peat and smoke separate. Write each reason to them in second person (you, your), max 14 words, and only quote numbers that appear above. Output exactly 4 lines, each: name | reason. No other text.";
        let items = [], raw = "", out = null, used = "";
        for (const m of ms) {
          try { out = await env.AI.run(m.id, { messages: [{ role: "user", content: prompt }], max_tokens: m.max || 400, temperature: 0.4, ...m.extra }); } catch (e) { raw = String(e); continue; }
          raw = String(out?.response ?? out?.choices?.[0]?.message?.content ?? "");
          items = raw.split(/\r?\n/).map((l) => l.replace(/^[-*\d.\s]+/, "").split("|")).filter((x) => x.length >= 2 && x[0].trim()).slice(0, 4).map((x) => ({ name: x[0].replace(/\*/g, "").trim(), why: x.slice(1).join("|").replace(/\*/g, "").trim() }));
          used = m.id; if (items.length) break;
        }
        return json(items.length ? { items, model: used } : { items, raw: raw.slice(0, 400) });
      }
      if (p === "/write" && request.method === "POST") {
        return json(await writeCard(env, await request.json(), url.searchParams.get("wm")));
      }
      return json({ error: "unknown route" }, 404);
    } catch (e) { return json({ error: String(e.message || e).slice(0, 300) }, 500); }
}

const MATCH_JS = String.raw`// Label → wine list matcher. Runs in the browser (phone), not the Worker, to keep Worker CPU tiny.
var STOP = new Set(["the", "whisky", "whiskey", "single", "malt", "year", "years", "old", "yr", "yo", "distillery", "distillers", "distilling", "company", "co",
  "and", "of", "scotch", "straight", "kentucky", "blended", "pure", "edition", "release", "bottled", "small", "batch", "aged"]);
var WEAK = new Set(["bourbon", "rye", "cask", "barrel", "reserve", "select", "special", "finish", "strength", "proof", "pot", "still"]);
function norm(s) {
  return String(s || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase()
    .replace(/&/g, " and ").replace(/[^a-z0-9]+/g, " ").trim();
}
function toks(s) { return norm(s).split(" ").filter(function (t) { return t && !STOP.has(t) && !/^\d+$/.test(t); }); }
function lev(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 9;
  var prev = [], cur = [], i, j;
  for (j = 0; j <= b.length; j++) prev[j] = j;
  for (i = 1; i <= a.length; i++) {
    cur = [i];
    for (j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}
function tokMatch(t, set) {
  if (set.has(t)) return 1;
  var best = 0;
  set.forEach(function (u) {
    if (t.length >= 4 && u.length >= 4 && (u.startsWith(t) || t.startsWith(u))) best = Math.max(best, 0.8);
    else if (t[0] === u[0] && t.length >= 5 && lev(t, u) <= 1) best = Math.max(best, 0.85);
    else if (t[0] === u[0] && t.length >= 7 && lev(t, u) <= 2) best = Math.max(best, 0.7);
  });
  return best;
}
function wt(t) { return WEAK.has(t) ? 0.35 : 1; }
function simT(SA, SB) {
  if (!SA.size || !SB.size) return 0;
  var hitA = 0, totA = 0, hitB = 0, totB = 0;
  SA.forEach(function (t) { totA += wt(t); hitA += wt(t) * tokMatch(t, SB); });
  SB.forEach(function (t) { totB += wt(t); hitB += wt(t) * tokMatch(t, SA); });
  var a = hitA / totA, b = hitB / totB;
  return (a + b) ? (2 * a * b) / (a + b) : 0;
}
function coverT(Q, T) {
  if (!T.size) return 0;
  var h = 0, tot = 0;
  T.forEach(function (t) { tot += wt(t); h += wt(t) * tokMatch(t, Q); });
  return h / tot;
}
function sim(a, b) { return simT(new Set(toks(a)), new Set(toks(b))); }

// Build once per page load.
function buildIndex(cache) {
  var wines = new Map(), byWinery = new Map();
  cache.forEach(function (e) {
    var key = norm(e.winery) + "|" + norm(e.wine_name);
    var w = wines.get(key);
    if (!w) {
      w = { key: key, winery: e.winery, wine_name: e.wine_name, region: e.region, W: new Set(toks(e.winery)), N: new Set(toks(e.wine_name)), vintages: [] };
      wines.set(key, w);
      var wk = norm(e.winery);
      byWinery.set(wk, (byWinery.get(wk) || 0) + 1);
    }
    w.vintages.push({ vintage: e.vintage, rating: e.your_rating });
  });
  var list = Array.from(wines.values()), pre = new Map();
  list.forEach(function (w, i) {
    w.solo = byWinery.get(norm(w.winery)) === 1;
    w.vintages.sort(function (a, b) { return (b.vintage || 0) - (a.vintage || 0); });
    new Set([].concat(Array.from(w.W), Array.from(w.N))).forEach(function (t) {
      var p = t.slice(0, 3);
      if (!pre.has(p)) pre.set(p, []);
      pre.get(p).push(i);
    });
  });
  return { list: list, pre: pre };
}

function matchLabel(read, idx, k) {
  k = k || 3;
  var REG = new Set(toks(read.region || ""));
  var QW = new Set(toks(read.winery || ""));
  var QN = new Set(toks([read.wine_name, read.grape].filter(Boolean).join(" ")));
  var QWN = new Set(toks([read.winery, read.wine_name].filter(Boolean).join(" ")));
  // region words must not count as winery/name evidence (e.g. "Beaujolais", "Alexander Valley")
  var QC = new Set(toks([read.winery, read.wine_name, read.grape, read.other_text].filter(Boolean).join(" ")).filter(function (t) { return !REG.has(t); }));
  var QA = new Set(toks([read.winery, read.wine_name, read.grape, read.region, read.other_text].filter(Boolean).join(" ")));
  var nameRead = toks(read.wine_name || "").filter(function (t) { return !WEAK.has(t); }).length > 0;
  var cand = new Set();
  QA.forEach(function (t) { (idx.pre.get(t.slice(0, 3)) || []).forEach(function (i) { cand.add(i); }); });
  var out = [];
  cand.forEach(function (i) {
    var w = idx.list[i];
    if (!w.WN) w.WN = new Set([].concat(Array.from(w.W), Array.from(w.N)));
    var sW = Math.max(simT(QW, w.W), coverT(QC, w.W) * 0.9);
    var sN = Math.max(simT(QN, w.N), coverT(QC, w.N) * 0.85);
    var score = 0.55 * sW + 0.45 * sN;
    if (sW < 0.3) score *= 0.5;
    if (sW >= 0.85 && w.solo && (!nameRead || sN >= 0.4)) score = Math.max(score, 0.9 * sW); // only wine from this producer, name not contradicted
    if (sW >= 0.3 || coverT(w.WN, QW) >= 0.8) score = Math.max(score, 0.9 * simT(QWN, w.WN)); // models sometimes swap winery / wine name
    out.push({ w: w, score: score, sN: sN });
  });
  out.sort(function (a, b) { return b.score - a.score; });
  return out.slice(0, k).map(function (o) {
    return {
      score: Math.round(o.score * 100) / 100, name_score: Math.round(o.sN * 100) / 100, key: o.w.key, winery: o.w.winery, wine_name: o.w.wine_name, region: o.w.region,
      vintages_on_file: o.w.vintages,
      exact_vintage_on_file: !!(read.vintage && o.w.vintages.some(function (x) { return Number(x.vintage) === Number(read.vintage); })),
    };
  });
}
function verdict(matches) {
  var top = matches[0];
  if (!top || top.score < 0.45) return "new";
  var gap = top.score - ((matches[1] && matches[1].score) || 0);
  if (top.score >= 0.8 && gap >= 0.15) return "confident";
  if (top.exact_vintage_on_file && top.score >= 0.7 && gap >= 0.05 && top.name_score >= 0.6) return "confident"; // producer + label year match a wine you have
  return "pick";
}
`;

const SCORE_JS = String.raw`// The Dram Room scoring: half your history (same line, producer, style, country), half a flavor model fit to your ratings. Runs in the browser.
var AX=["peat","smoke","maritime","nutty","sherry","fruit","spice","sweet","floral"];
var AXL={peat:"Peat",smoke:"Smoke",maritime:"Maritime",nutty:"Nutty",sherry:"Sherry",fruit:"Fruit",spice:"Spice",sweet:"Sweet",floral:"Floral"};
// Style words, used wherever the shared app looks for a "grape"
var GRAPES=["single pot still","blended malt","single malt","tennessee","bourbon","rye","corn","wheat","blend"];
var REGION_AVG={};
function wineCat(id){return null}
function findGrape(texts){var t=" "+texts.map(norm).join(" ")+" ";for(var i=0;i<GRAPES.length;i++)if(t.indexOf(" "+GRAPES[i]+" ")>=0)return GRAPES[i];return null}
function producerMatch(a,b){var s=norm(a),q=norm(b);return !!s&&!!q&&(s.indexOf(q)>=0||q.indexOf(s)>=0)}
function avg(xs){return xs.length?xs.reduce(function(a,b){return a+b},0)/xs.length:null}
var r2=function(x){return Math.round(x*100)/100};
function wClamp(x,a,b){return Math.max(a,Math.min(b,x))}
function ageNum(v){var m=String(v==null?"":v).match(/\d+/);return m?m[0]:""}
var WSTOP=new Set(["the","whisky","whiskey","single","malt","year","years","old","yr","yo","distillery","distillers","company","co","and","of","scotch","japanese","irish","blended","pure","edition","release"]);
function wtoks(s){return norm(s).split(" ").filter(function(t){return t&&!WSTOP.has(t)&&!/^\d+$/.test(t)})}
function wOverlap(A,B){if(!A.size||!B.size)return 0;var n=0;A.forEach(function(t){if(B.has(t))n++});return n/Math.min(A.size,B.size)}
function sameProducerW(a,b){return wOverlap(new Set(wtoks([a.winery,a.distillery].join(" "))),new Set(wtoks([b.winery,b.distillery].join(" "))))>=0.99}
function sameExprW(a,b){if(!sameProducerW(a,b))return false;var bd=new Set(wtoks([a.winery,a.distillery,b.winery,b.distillery].join(" ")));
  var f=function(w){var o=new Set();wtoks(w.wine_name).forEach(function(t){if(!bd.has(t))o.add(t)});return o},A=f(a),B=f(b);
  if(!A.size&&!B.size)return true;if(!A.size||!B.size)return false;var n=0;A.forEach(function(t){if(B.has(t))n++});return n/Math.max(A.size,B.size)>=0.6}
function sameBottleW(a,b){return sameExprW(a,b)&&ageNum(a.vintage)===ageNum(b.vintage)}
function flavorOf(e){if(!e)return null;if(e._fl!==undefined)return e._fl;var f=e.flavor;if(typeof f==="string"){try{f=JSON.parse(f)}catch(x){f=null}}e._fl=f&&typeof f==="object"?f:null;return e._fl}
// Flavor profiles looked up for bottles that aren't in your log yet (filled by /api/profile)
var FLAV={};
function flavKey(id){return norm(id.winery)+"|"+norm(id.wine_name)+"|"+ageNum(id.vintage)}
function profOf(id){return FLAV[flavKey(id)]||null}
function idFull(id,cache){var o={winery:id.winery,wine_name:id.wine_name,vintage:id.vintage,distillery:id.distillery||"",style:id.style||"",country:id.country||"",region:id.region||"",abv:id.abv||null,flavor:id.flavor||null,known:true};
  var e=(cache||[]).filter(function(z){return sameExprW(o,z)}),ex=e.filter(function(z){return sameBottleW(o,z)})[0]||e[0],pr=profOf(id);
  if(ex){if(!o.flavor)o.flavor=flavorOf(ex);if(!o.style)o.style=ex.regional_wine_style||"";if(!o.country)o.country=ex.country||"";if(!o.region)o.region=ex.region||"";if(!o.distillery)o.distillery=ex.distillery||"";if(!o.abv&&ex.abv)o.abv=ex.abv}
  if(pr){if(!o.flavor)o.flavor=pr.flavor||null;if(!o.style)o.style=pr.style||"";if(!o.country)o.country=pr.country||"";if(!o.region)o.region=pr.region||"";if(!o.distillery)o.distillery=pr.distillery||"";if(!o.abv&&pr.abv)o.abv=pr.abv;if(pr.known===false)o.known=false}
  if(!o.style&&id.grapeHint)o.style=id.grapeHint;return o}
function ridgeFit(train,lam){lam=lam==null?3:lam;var n=AX.length,mu=avg(train.map(function(x){return x.your_rating}));
  var X=train.map(function(x){var f=flavorOf(x);return AX.map(function(k){return Number(f[k]||0)})});
  var m=AX.map(function(_,j){return avg(X.map(function(r){return r[j]}))}),Xc=X.map(function(r){return r.map(function(v,j){return v-m[j]})}),y=train.map(function(x){return x.your_rating-mu}),M=[];
  for(var a=0;a<n;a++){var row=[];for(var b=0;b<n;b++){var s=a===b?lam:0;for(var i=0;i<Xc.length;i++)s+=Xc[i][a]*Xc[i][b];row.push(s)}var bv=0;for(var i2=0;i2<Xc.length;i2++)bv+=Xc[i2][a]*y[i2];row.push(bv);M.push(row)}
  for(var c=0;c<n;c++){var p=c;for(var r=c+1;r<n;r++)if(Math.abs(M[r][c])>Math.abs(M[p][c]))p=r;var tmp=M[c];M[c]=M[p];M[p]=tmp;for(var r2_=0;r2_<n;r2_++)if(r2_!==c){var f=M[r2_][c]/M[c][c];for(var j=0;j<=n;j++)M[r2_][j]-=f*M[c][j]}}
  var beta=M.map(function(r,i){return r[n]/r[i]}),W={};AX.forEach(function(k,j){W[k]=beta[j]});
  return {mu:mu,m:m,beta:beta,weights:W,predict:function(fl){var s=mu;for(var j=0;j<n;j++)s+=beta[j]*(Number(fl[AX[j]]||0)-m[j]);return s}}}
var MODEL=null,MODEL_SIG="";
function modelFor(L){var sig=L.length+":"+L.reduce(function(s,x){return s+x.your_rating},0).toFixed(2);if(MODEL&&MODEL_SIG===sig)return MODEL;MODEL=L.length>=3?ridgeFit(L):null;MODEL_SIG=sig;return MODEL}
function isFlagged(w){var M=(typeof PROFILE!=="undefined"&&PROFILE.misses)||[];for(var i=0;i<M.length;i++){var m=M[i];if((m.style&&norm(w.style)===norm(m.style))||(m.country&&norm(w.country)===norm(m.country)))return m.label||"This style"}return false}
function flavorReason(t,model){if(!t.flavor||!model)return "";var up=null,down=null;
  AX.forEach(function(k){var v=Number(t.flavor[k]||0),w=model.weights[k],c=(v-2)*w;if(Math.abs(c)<0.15)return;
    var txt=c>0?(v>2?AXL[k]+" is a plus for you":"No heavy "+AXL[k].toLowerCase()+", which suits you"):(v>2?AXL[k]+" tends to pull your scores down":"Light on the "+AXL[k].toLowerCase()+" you usually like");
    if(c>0&&(!up||c>up.c))up={c:c,txt:txt};if(c<0&&(!down||c<down.c))down={c:c,txt:txt}});
  if(up&&down)return up.txt+"; "+down.txt.charAt(0).toLowerCase()+down.txt.slice(1);return up?up.txt:down?down.txt:"Middle of the road for your palate"}

// id: { winery (brand), wine_name (expression), vintage (age), region, style, country, grapeHint }
function predict(id,cache){
  var t=idFull(id,cache),all=cache.filter(function(e){return e.your_rating!=null}),L=all.filter(function(e){return flavorOf(e)});
  var mine=all.filter(function(e){return sameBottleW(t,e)});
  if(mine.length){var r=avg(mine.map(function(e){return e.your_rating}));return {score:r2(r),tier:1,confidence:"high",variety:t.style||null,cat:null,reason:"Your own rating.",parts:null,t:t}}
  var line=all.filter(function(e){return sameExprW(t,e)&&!sameBottleW(t,e)}),prod=all.filter(function(e){return sameProducerW(t,e)&&!sameExprW(t,e)});
  var sty=all.filter(function(e){return t.style&&norm(e.regional_wine_style)===norm(t.style)}),ctry=all.filter(function(e){return t.country&&norm(e.country)===norm(t.country)});
  var P={},num=0,den=0;[[line,0.40,"line"],[prod,0.25,"producer"],[sty,0.20,"style"],[ctry,0.15,"country"]].forEach(function(p){if(p[0].length){var a=avg(p[0].map(function(e){return e.your_rating}));num+=a*p[1];den+=p[1];P[p[2]]={avg:a,n:p[0].length}}});
  var overall=avg(all.map(function(e){return e.your_rating}))||3,base=den?num/den:overall;
  var model=modelFor(L),flav=t.flavor&&model?model.predict(t.flavor):base;
  var s=0.5*base+0.5*flav,flagged=isFlagged(t);if(flagged)s-=0.3;
  var cap=Math.max(4.7,Math.max.apply(null,all.map(function(e){return e.your_rating}).concat([0])));s=wClamp(s,1,cap);
  var conf=line.length||prod.length>=3?"high":(prod.length>=1||sty.length>=3)?"medium":"low";
  if(!t.flavor||t.known===false)conf=conf==="high"?"medium":"low";
  var hs=P.line?"another age of this ("+P.line.avg.toFixed(1)+")":P.producer?"your "+(t.winery||"producer")+" average ("+P.producer.n+")":P.style?"your "+t.style+" average ("+P.style.n+")":P.country?"your "+t.country+" average ("+P.country.n+")":"your overall average";
  var why=flagged?flagged+" has been a reliable miss for you":P.line?"You've had another age of this: "+P.line.avg.toFixed(1):P.producer&&P.producer.n>=2?"Your "+(t.winery||t.distillery)+" average is "+P.producer.avg.toFixed(1)+" over "+P.producer.n:t.flavor?flavorReason(t,model):"Based on style and country only";
  return {score:r2(s),tier:2,confidence:conf,variety:t.style||null,cat:null,reason:why+".",base:base,flavorScore:flav,flagged:flagged,t:t,
    parts:[{label:"Your history",value:r2(base),weight:0.5,src:hs},{label:"Flavor fit",value:r2(flav),weight:0.5,src:t.flavor?(model?"flavor model from "+L.length+" rated":"not enough rated yet"):"no flavor profile yet"}].concat(flagged?[{label:"Known miss",value:-0.3,weight:1,src:flagged}]:[])}}

function scoreColor(s){s=Math.round(Number(s)*10)/10;return s>=4.0?"#4ade80":s>=3.0?"#facc15":s>=2.4?"#D85A30":"#ef4444"}
var CONF_COLOR={high:"#4ade80",medium:"#EF9F27",low:"#D85A30"};
function wineClass(){return null}
// ---- How to drink it, ice, smoker, occasions (instant rules) ----
function serveFor(t){var f=t.flavor||{},abv=Number(t.abv||0),nm=norm([t.wine_name,t.style].join(" "));
  if(abv>=50||/cask strength|barrel proof|full proof|batch strength/.test(nm))return {how:"Neat, then a few drops of water",glass:"Glencairn",why:"High proof; water opens it up."};
  if(/highball/.test(nm)||(norm(t.style).indexOf("japanese blend")===0&&Number(f.peat||0)<=1))return {how:"Neat or as a highball",glass:"Glencairn, or a tall glass with soda",why:"Light blends shine in a highball too."};
  if(Number(f.peat||0)>=3)return {how:"Neat, maybe one drop of water",glass:"Glencairn",why:"Water can bring out the sweeter side under the peat."};
  return {how:"Neat",glass:"Glencairn",why:"Taste it as it is first."}}
function rocksFor(t){var f=t.flavor||{},abv=Number(t.abv||0),nm=norm([t.wine_name,t.style].join(" ")),unk=!abv;if(unk&&/cask strength|barrel proof|full proof|batch strength/.test(nm)){abv=55;unk=false}var a=abv||43;
  if(a>=55)return {icon:"🧊",label:"Rocks welcome",c:"#7dd3fc",why:"High proof, so the melt brings it down to a comfortable strength instead of washing it out.",best:15};
  if(a>=46)return {icon:"🧊",label:"Rocks OK",c:"#f0c987",why:"Enough proof to take some melt without losing its character.",best:10,unk:unk};
  var del=Number(f.floral||0)>=4||Number(f.sherry||0)>=4;
  if(a<=41||del)return {icon:"🥃",label:"Better neat",c:"#f08a74",why:(a<=41?"Already low proof":"Delicate profile")+". One cube waters it down past its best in about 4 minutes, and the cold mutes it.",best:4,unk:unk};
  return {icon:"⏱",label:"Quick rocks only",c:"#EF9F27",why:"Standard proof thins fast on ice, so sip it early.",best:5,unk:unk}}
function smokerFor(t){var f=t.flavor||{},pk=Number(f.peat||0),sm=Number(f.smoke||0),v,why,secs=null;
  if(pk>=4||sm>=4){v="Skip it";why="Already heavy on peat or smoke; more smoke just piles on."}
  else if(Number(f.floral||0)>=4&&pk<=1&&sm<=1){v="Skip it";why="Delicate and floral; smoke would flatten what makes it nice."}
  else if(pk<=1&&sm<=1){v="Try it";why="Light, smoke-free profile; cherrywood adds a layer it's missing.";secs="20–30 s"}
  else{v="A touch";why="Already has some peat or smoke; a short touch adds a little, not much.";secs="10–15 s"}
  return {verdict:v,why:why,wood:secs?"Cherrywood":null,seconds:secs}}
var OCC_KEYS=["Nightcap","Casual evening","With food","Showing off"];
function occasionsFor(t,score){var f=t.flavor||{},g=function(k){return Number(f[k]||0)},d=score-3.3;
  var rich=(g("nutty")+g("sherry")+g("sweet"))/3,easy=5-(g("peat")+g("smoke")+g("spice"))/3,bold=(g("peat")+g("smoke")+g("spice")+g("maritime"))/4,age=Number(ageNum(t.vintage)||0);
  var R={"Nightcap":[2+rich*0.6+d,"Rich and rounded, made for slow sipping","Pleasant enough to close the night","Too light or sharp for a nightcap"],
    "Casual evening":[1.5+easy*0.5+d,"Easygoing, no homework needed","Fine for an easy night","A lot going on for casual sipping"],
    "With food":[2+bold*0.6+d,"Bold enough to stand up to food","Works with milder dishes","Gets lost next to big flavors"],
    "Showing off":[score+(age>=15?0.5:0)-0.3,age>=15?"Old enough to impress":"A bottle you'd pour proudly","Solid, not a showpiece","Not the one to show off"]},o={};
  OCC_KEYS.forEach(function(k){var r=R[k],s=wClamp(Math.round(r[0]),1,5);o[k]={score:s,reason:s>=4?r[1]:s===3?r[2]:r[3]}});
  return o}
function rulesFor(id,p,viv){var t=p&&p.t||idFull(id,typeof CACHE!=="undefined"&&CACHE||[]);return {cls:null,serve:serveFor(t),rocks:rocksFor(t),smoker:smokerFor(t),occasions:occasionsFor(t,p.score),pairings:[],src:"rules"}}
// Whiskey fields saved with a rating or a bar bottle
function wCat(style,country){var s=norm(style),c=norm(country);if(s.indexOf('scotch')===0)return 'Scotch';if(s.indexOf('japanese')===0)return 'Japanese';if(s.indexOf('irish')===0)return 'Irish';if(s.indexOf('canadian')===0)return 'Canadian';if(c==='usa'||c==='united states'||s==='bourbon'||s==='tennessee whiskey'||s.indexOf('american')===0)return 'American';return 'World'}
function drinkExtra(id){var t=idFull(id,typeof CACHE!=='undefined'&&CACHE||[]);return {style:t.style||'',country:t.country||'',region:t.region||id.region||'',wine_type:wCat(t.style,t.country),distillery:t.distillery||null,abv:t.abv||null,flavor:t.flavor?JSON.stringify(t.flavor):null}}
// Flavor profiles for every bottle on a scanned list (one batch), then re-score the list
function menuProf(){if(!MENU||MENU.profReq)return;var need=MENU.items.filter(function(x){return !idFull(x.id,CACHE).flavor});if(!need.length)return;MENU.profReq=true;var M=MENU;
  fetch('/api/profile',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({items:need.slice(0,40).map(function(x){return {brand:x.id.winery,name:x.id.wine_name,age:x.id.vintage||null,text:[x.st.read.grape,x.id.region].filter(Boolean).join(' ')}})})}).then(function(r){return r.json()}).then(function(j){
    (j&&j.items||[]).forEach(function(it,i){if(it&&need[i])FLAV[flavKey(need[i].id)]=it});if(MENU!==M)return;M.items.forEach(function(x){x.p=predict(x.id,CACHE)});renderMenu()}).catch(function(){})}
`;
const APP_HTML = String.raw`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#17120d"><title>The Dram Room</title><style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:0;padding:16px;background:#17120d;color:#f5ede0;max-width:520px;margin:0 auto}
h1{font-size:18px;margin:4px 0 12px;color:#b5a892;font-weight:600}.tq{display:flex;gap:8px;margin-top:10px}.tq input{flex:1;min-width:0;background:#2a2016;border:1px solid #3a2d20;color:#f5ede0;border-radius:10px;padding:11px 12px;font-size:16px}.tq button{background:#3a2d20;border:1px solid #3a2d20;color:#f5ede0;border-radius:10px;padding:0 16px;font-size:15px;font-weight:600}.logo{display:flex;align-items:center;gap:12px;margin:4px 0 14px}.lw{font-family:Georgia,'Times New Roman',serif;font-style:italic;font-size:30px;font-weight:700;color:#f5ede0;letter-spacing:-.5px;line-height:1.1}.lt{font-size:12px;color:#b5a892;margin-top:2px}.trl{display:flex;flex-wrap:wrap;gap:12px;font-size:12px;color:#b5a892;margin:4px 0 12px}.trl span{display:flex;align-items:center;gap:6px}.trr{margin-bottom:12px}.trh{display:flex;justify-content:space-between;align-items:baseline;font-size:11px;color:#9b8f7f;margin-bottom:5px}.trh b{color:#e8dcc8;font-size:13px;font-weight:600}.trt{position:relative;height:14px;margin:0 7px}.trt:before{content:'';position:absolute;left:0;right:0;top:6px;height:2px;background:#3a2d20;border-radius:2px}.trd{display:inline-block;width:14px;height:14px;border-radius:50%;box-sizing:border-box}.trt .trd{position:absolute;top:0;transform:translateX(-50%)}.trd.o{border:2px solid #b5a892;background:#17120d}.trd.f{background:#f0c987;border:2px solid #17120d}.trd.t{background:#d98e2b;border:2px solid #17120d}.tre{display:flex;justify-content:space-between;font-size:11px;color:#8a7d6a;margin-top:3px}.trln{display:none}
label.btn{display:block;text-align:center;padding:18px;border-radius:14px;background:#d98e2b;color:#1f1206;font-size:18px;font-weight:600;cursor:pointer}
input[type=file]{display:none}.muted{color:#9b8f7f;font-size:13px}.thumb{width:100%;max-height:330px;cursor:zoom-in;object-fit:cover;border-radius:12px;margin:12px 0 4px}#shov{position:fixed;inset:0;background:rgba(10,8,6,.88);z-index:50;display:flex;align-items:center;justify-content:center;padding:16px}.shb{max-width:420px;width:100%;text-align:center}.shb img{width:100%;max-height:72vh;object-fit:contain;border-radius:12px;box-shadow:0 6px 24px rgba(0,0,0,.6)}.thumb.lim{object-fit:contain;background:#1d1711}.thumb.limo{filter:grayscale(1) brightness(.8);border:2px dashed #8a7d6a;box-sizing:border-box}
.card{background:linear-gradient(160deg,#2a2016 0%,#1c150f 100%);border:1px solid #3a2d20;border-radius:20px;padding:26px 22px;text-align:center;margin:12px 0;box-shadow:0 8px 32px rgba(0,0,0,.4)}
.ring-wrap{position:relative;width:140px;height:140px;margin:0 auto 12px}.ring-wrap svg{transform:rotate(-90deg)}
.ring-bg{fill:none;stroke:#3a2d20;stroke-width:10}.ring-fg{fill:none;stroke-width:10;stroke-linecap:round;transition:stroke-dashoffset .6s}
.ring-label{position:absolute;inset:0;display:flex;align-items:center;justify-content:center}.score{font-size:38px;font-weight:700}
.confidence{font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;margin-bottom:16px}
.wine-name{font-size:20px;font-weight:700;margin-bottom:4px}.wine-meta{font-size:14px;color:#b5a892;margin-bottom:12px}
.reason{font-size:13px;color:#9b8f7f;line-height:1.5;border-top:1px solid #3a2d20;padding-top:12px}
.chips{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:10px 0 0}.hr{border-top:1px solid #3a2d20;margin:14px 0 0}
.chip{background:#2a2016;border:1px solid #3a2d20;color:#f5ede0;border-radius:999px;padding:7px 12px;font-size:14px}.chip.on{background:#d98e2b;border-color:#d98e2b;color:#1f1206}
.why{margin-top:12px;font-size:13px;text-align:left;display:none}.why.open{display:block}.why div{display:flex;justify-content:space-between;padding:4px 0;border-top:1px solid #3a2d20;gap:8px}
.link{background:none;border:0;color:#b5a892;text-decoration:underline;font-size:13px;margin-top:10px;cursor:pointer}
.alt{background:#231c1b;border-radius:12px;padding:6px 12px;margin:8px 0}.alt button{display:flex;justify-content:space-between;width:100%;background:none;border:0;border-top:1px solid #333;color:#eee;padding:10px 0;text-align:left;font-size:15px;gap:8px}
.alt button:first-child{border-top:0}.alt button.on{color:#facc15}.s{color:#9c9}
.fc{text-align:left}.fc .summary{font-size:14px;font-style:italic;color:#d4c8b5;text-align:center;margin:0 0 18px;line-height:1.5;border-bottom:1px solid #3a2d20;padding:0 4px 16px}
.sec{margin-bottom:18px}.st{font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:#9b8f7f;margin-bottom:8px;font-weight:600}
.row{display:flex;gap:10px;margin-bottom:10px}.box{flex:1;background:#221a12;border:1px solid #3a2d20;border-radius:12px;padding:12px;text-align:center}
.box.un{opacity:.45}.bl{font-size:11px;color:#9b8f7f;text-transform:uppercase;letter-spacing:.5px;margin-bottom:4px}.bv{font-size:20px;font-weight:700}.bv.ut{font-size:14px;font-weight:500;color:#6b5f4f}.bs{font-size:11px;color:#9b8f7f;margin-top:2px}
.adv{background:#221a12;border:1px solid #3a2d20;border-radius:12px;padding:12px;font-size:13px;color:#d4c8b5;line-height:1.5}
.tags{display:flex;flex-wrap:wrap;gap:8px}.tag{background:#2f261a;border:1px solid #3a2d20;border-radius:20px;padding:6px 14px;font-size:13px;color:#e8dcc8}
.pn{font-size:11px;color:#8a7d6a;margin-top:8px;font-style:italic}.og{display:grid;grid-template-columns:1fr 1fr;gap:10px}.oi{background:#221a12;border-radius:10px;padding:10px 12px}
.on{font-size:12px;color:#b5a892;margin-bottom:4px}.os{font-size:18px;font-weight:700}.or{font-size:11px;color:#8a7d6a;line-height:1.4}
.si{display:flex;justify-content:space-between;background:#221a12;border-radius:10px;padding:10px 12px;margin-bottom:8px;font-size:13px;gap:8px}.sr{font-weight:700;color:#4ade80}
.su{background:#221a12;border-radius:10px;padding:10px 12px;font-size:12px;color:#6b5f4f;font-style:italic;text-align:center}
.tn{background:#221a12;border:1px solid #3a2d20;border-radius:12px;padding:12px;font-size:13px;line-height:1.6;color:#d4c8b5;font-style:italic}
.ld{color:#6b5f4f;font-size:13px;font-style:italic;text-align:center;padding:8px}
.exb{cursor:pointer}.exd{margin-top:8px;background:#1d1711;border:1px solid #3a2d20;border-radius:10px;padding:8px 12px;text-align:left;font-size:13px}.exd div{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #2a2016;color:#e8dcc8}.exd .exf{border-bottom:0;color:#9b8f7f}.exl{display:block;margin-top:6px;color:#f0c987;font-size:12px}.cfm{display:inline-block;margin-left:5px;vertical-align:2px;font-size:10px;font-weight:400;color:#b5a892;letter-spacing:1px}.wls{white-space:nowrap}.cli .wls{flex:none;width:84px;display:flex;align-items:center;justify-content:center}.cli .cfm{width:26px;text-align:left}.tni{background:#221a12;border-radius:10px;padding:9px 12px;margin-bottom:6px}.tni b{display:block;font-size:13px;color:#e8dcc8}.tni span{font-size:12px;color:#9b8f7f}
.why>div>span:last-child{white-space:nowrap;flex:none;text-align:right;padding-left:6px}.why>div>span:first-child{flex:1;min-width:0}.navl{display:flex;justify-content:space-between;gap:10px;margin:10px 0 2px;font-size:13px}.navb{gap:8px;margin:14px 0 6px}.navb .wlink{flex:1;display:flex;align-items:center;justify-content:center;text-align:center;white-space:normal;line-height:1.25;min-height:50px;padding:8px 4px;font-size:15px;font-weight:600;text-decoration:none;background:#221a12;border:1px solid #3a2d20;border-radius:12px;box-sizing:border-box}.navb .wlink:active{background:#2f261a}.hdr{display:flex;align-items:center;justify-content:space-between;gap:8px}.hdr>.logo{flex:1;min-width:0}body.home .hm{display:none}.hm{position:relative;flex:none;margin-bottom:8px}.hm>summary{list-style:none;display:flex;align-items:center;justify-content:center;width:46px;height:46px;border-radius:12px;background:#221a12;border:1px solid #3a2d20;color:#f0c987;font-size:22px;cursor:pointer;user-select:none;-webkit-tap-highlight-color:transparent}.hm>summary::-webkit-details-marker{display:none}.hm[open]>summary{background:#2f261a}.hmp{position:absolute;right:0;top:54px;z-index:60;width:230px;background:#221a12;border:1px solid #3a2d20;border-radius:14px;padding:6px;box-shadow:0 14px 32px rgba(0,0,0,.55);box-sizing:border-box}.hmi{display:flex;align-items:center;gap:12px;width:100%;min-height:50px;padding:0 14px;margin:0;box-sizing:border-box;background:none;border:0;border-radius:10px;color:#f0c987;font-size:16px;font-weight:600;font-family:inherit;text-align:left;cursor:pointer}.hmi:active{background:#2f261a}.hmi.hms{background:#d98e2b;color:#1f1206;margin-bottom:4px;letter-spacing:.5px}.stb{margin:10px 0 0}.stb .wlink{min-height:46px}body:not(.home) #dock,body:not(.home) .navb{display:none}.acwrap{margin-top:4px}.achd{display:flex;gap:14px;align-items:center;background:linear-gradient(135deg,var(--acbg),var(--acin));border:1px solid var(--acln);border-radius:16px;padding:16px}.aclv{width:64px;height:64px;flex:none;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:32px;background:radial-gradient(circle at 35% 30%,#fff5 0,#e2b33c 45%,#a87a1e 100%);box-shadow:0 0 0 2px #e2b33c,0 6px 18px #e2b33c44}.acb{flex:1;min-width:0}.acsub{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--acmu)}.aclname{font-size:22px;font-weight:700;color:var(--acgold);font-family:Georgia,serif;margin:2px 0 6px}.acstats{display:flex;gap:8px;margin:10px 0 4px}.acstats>div{flex:1;background:var(--acbg);border:1px solid var(--acln);border-radius:12px;padding:10px 4px;text-align:center}.acstats b{display:block;font-size:20px;color:var(--actx)}.acstats span{font-size:11px;color:var(--acmu)}.acsec{margin:20px 2px 8px;font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--acgold)}.acmu{color:var(--acmu);font-weight:500;letter-spacing:0}.acrow{display:flex;gap:14px;align-items:center;background:var(--acbg);border:1px solid var(--acln);border-radius:14px;padding:12px 14px;margin-bottom:8px}.acoff{opacity:.62}.acm{position:relative;flex:none}.acm svg{display:block;filter:drop-shadow(0 3px 6px rgba(0,0,0,.45))}.actg{font:italic 14px/1.3 Georgia,serif;color:var(--acgold);margin:3px 0 2px}.acr{position:absolute;bottom:-6px;left:50%;transform:translateX(-50%);font-style:normal;font-size:10px;font-weight:800;background:#17120d;color:#f5ede0;border-radius:8px;padding:1px 6px;border:1px solid #ffffff33}.acn{font-size:15px;font-weight:700;color:var(--actx)}.actn{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;margin-left:4px}.acnew{font-size:10px;font-weight:800;background:#e0607a;color:#fff;border-radius:6px;padding:1px 6px;margin-left:4px;vertical-align:2px}.acd{font-size:13px;color:var(--acmu);margin-top:2px;line-height:1.35}.acbar{height:6px;border-radius:4px;background:var(--acin);margin-top:8px;overflow:hidden}.acbar span{display:block;height:100%;border-radius:4px;background:linear-gradient(90deg,var(--acgold),#e2b33c)}.acbar.acbig{height:8px}.acv{font-size:11px;color:var(--acmu);margin-top:4px}.acp{display:none}.acp i{width:14px;height:4px;border-radius:2px;background:var(--acln)}.acfoot{font-size:11px;color:var(--acmu);text-align:center;margin:18px 0 8px}.navb .wlink.achb{flex-direction:column;position:relative;min-height:56px}.achb .acbn{display:block;font-size:12px;font-weight:500;opacity:.75;margin-top:3px}.acdot{position:absolute;top:9px;right:12px;width:9px;height:9px;border-radius:50%;background:#e0607a}.actoast{position:fixed;left:50%;top:14px;transform:translate(-50%,-140%);transition:transform .35s ease;z-index:90;display:flex;gap:12px;align-items:center;background:#221a12;border:1px solid #e2b33c;color:#f5ede0;border-radius:14px;padding:12px 16px;box-shadow:0 10px 30px rgba(0,0,0,.6);font-size:14px;max-width:88%;cursor:pointer}.actoast.acin{transform:translate(-50%,0)}.actoast b{color:#f0c987;font-size:12px;letter-spacing:.08em;text-transform:uppercase}.acti{display:flex}.acti .acm svg{filter:none}.acwrap{--acbg:#221a12;--acln:#3a2d20;--acgold:#f0c987;--actx:#e8dcc8;--acmu:#9c8e78;--acin:#17120d}.cli{display:flex;align-items:center;gap:10px;width:100%;background:#221a12;border:0;border-radius:10px;padding:10px 12px;margin-bottom:8px;color:#e8dcc8;text-align:left;cursor:pointer}.clt{flex:1;font-size:13px;min-width:0}.clt b{display:block;color:#e8dcc8;font-weight:600}.clt span{font-size:11px}.clc{font-size:12px;color:#9b8f7f;background:#2f261a;border-radius:999px;padding:2px 8px}
.opv small{display:block;font-size:10px;font-weight:400;color:#8a7d6a;text-align:right}.opv{text-align:right}.wts{display:flex;gap:4px;overflow-x:auto;margin:-6px -4px 14px;padding:0 4px 4px;scrollbar-width:none}.wts button{flex:none;background:none;border:0;border-bottom:2px solid transparent;color:#9b8f7f;font-size:13px;padding:6px 8px}.wts button.on{color:#f5ede0;border-bottom-color:#d98e2b;font-weight:600}
.tp{text-align:left}.crumbs{font-size:13px;color:#9b8f7f;margin-bottom:12px}.crumbs button{background:none;border:0;color:#f0c987;font-size:13px;padding:0;cursor:pointer}.tph{display:flex;justify-content:space-around;text-align:center;margin-bottom:14px}.tph b{display:block;font-size:22px;color:#f5ede0}.tph span{font-size:11px;color:#9b8f7f;text-transform:uppercase;letter-spacing:.5px}.dvg.dvn{grid-template-columns:96px 1fr 42px}.dvx{font-size:12px;text-align:right;font-variant-numeric:tabular-nums}.dvg{display:grid;grid-template-columns:70px 1fr 42px;gap:12px 10px;align-items:center;font-size:13px;color:#e8dcc8;margin:6px 0 2px}.dv{position:relative;height:10px;background:#221a12;border-radius:999px}.dv:after{content:'';position:absolute;left:50%;top:-3px;bottom:-3px;width:1px;background:#4a3c2c}.dv i{position:absolute;top:0;bottom:0;border-radius:999px}
.tabs{display:flex;flex-wrap:wrap;justify-content:center;gap:6px;margin:0 0 10px}.tabs button{flex:none}.tabs button{background:#221a12;border:1px solid #3a2d20;color:#b5a892;border-radius:999px;padding:6px 12px;font-size:12px}.tabs button.on{background:#d98e2b;border-color:#d98e2b;color:#1f1206}.pie{display:block;width:200px;height:200px;margin:6px auto 12px}.pie path,.pie circle{cursor:pointer}.tlg{display:flex;flex-direction:column;gap:4px}.tlh{display:grid;grid-template-columns:12px 1fr auto 52px;gap:8px;font-size:10px;color:#8a7d6a;text-transform:uppercase;letter-spacing:.5px;padding:0 10px}.tlh span:last-child{text-align:right}.tli{display:grid;grid-template-columns:12px 1fr auto 52px;gap:8px;align-items:center;background:#221a12;border:0;border-radius:8px;padding:8px 10px;color:#e8dcc8;font-size:13px;text-align:left;cursor:pointer}.sw2{width:12px;height:12px;border-radius:3px}.tlc{font-size:12px;color:#9b8f7f}.tla{font-weight:700;text-align:right}
.opi{font-size:12px;color:#9b8f7f;padding:4px 0 6px;line-height:1.4}.why .opr{align-items:center}.opr b{display:block;font-size:13px;color:#e8dcc8;font-weight:600}.opn{display:block;font-size:11px;color:#8a7d6a;line-height:1.35}.opv{font-size:18px;font-weight:700;flex:none}.acts{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin-top:10px}.clr{display:flex;align-items:center;gap:6px;padding:6px 0;border-bottom:1px solid #2f261a}.clrn{flex:1;font-size:14px;color:#e8dcc8}.mini{background:#2a2016;border:1px solid #3a2d20;color:#e8dcc8;border-radius:999px;padding:6px 10px;font-size:12px}.clm{margin-top:10px;font-size:13px;color:#b5a892}.clm b{display:block;color:#e8dcc8;margin-bottom:6px}.cstep{display:flex;align-items:center;gap:12px;margin-bottom:8px}.cstep span{font-size:20px;font-weight:700;color:#f5ede0;min-width:24px;text-align:center}.cloc,.clm select{display:block;width:100%;box-sizing:border-box;margin-top:6px;background:#2a2016;border:1px solid #3a2d20;color:#f5ede0;border-radius:8px;padding:9px 10px;font-size:16px}.clm select{display:inline-block;width:auto;margin:0 6px}.cdiv{display:flex;align-items:center;justify-content:center;gap:10px;margin:20px 0 10px;font-size:11px;font-weight:600;letter-spacing:2.5px;text-transform:uppercase;color:#d4af5a}.cdiv:before,.cdiv:after{content:'';flex:1;height:1px;background:#6b5a36}.cdo{border:1px solid #6b5a36;background:#211a12}.cll{display:block;color:#9b8f7f;font-size:11px}.act{background:#2a2016;border:1px solid #3a2d20;color:#e8dcc8;border-radius:999px;padding:8px 14px;font-size:13px}.wlink{color:#f0c987;cursor:pointer;white-space:nowrap;font-style:normal}.wlso{margin:10px 0 12px;font-size:13px;display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center}.wlso .wlink{font-size:13px}.wlso .wlink.on{text-decoration:underline;font-weight:600}.tnta{width:100%;box-sizing:border-box;background:#2a2016;border:1px solid #3a2d20;color:#f5ede0;border-radius:10px;padding:10px 12px;font-size:16px;font-family:inherit;line-height:1.5;resize:vertical}.tnb{display:flex;gap:8px;justify-content:center;margin-top:8px}.tnu{cursor:pointer}.deep{margin-top:12px;background:#1d1711;border:1px solid #3a2d20;border-radius:12px;padding:12px;text-align:left}.dsum{font-size:14px;line-height:1.5;margin-bottom:8px;color:#e8dcc8}.dr{display:flex;gap:10px;font-size:13px;padding:5px 0;border-top:1px solid #2a2016}.dr b{flex:none;width:78px;color:#9b8f7f;font-weight:600}.dr span{flex:1;color:#d4c8b5;line-height:1.4}.dsrc{font-size:11px;color:#8a7d6a;margin-top:8px;line-height:1.5}.dsrc a{color:#b5a892}.dcx{background:#3b2a07;color:#facc15;border-radius:8px;padding:8px 10px;font-size:13px;margin-bottom:8px;display:flex;gap:8px;align-items:center;justify-content:space-between}body:not(.home) .quip{display:none}.quip{min-height:calc(100vh - 400px);display:flex;flex-direction:column;align-items:center;justify-content:center;cursor:pointer;-webkit-tap-highlight-color:transparent;padding:10px 4px}.qb{position:relative;background:#221a12;border:1px solid #3a2d20;border-radius:18px;padding:20px 22px;max-width:340px;text-align:center}.qb:before{content:'';position:absolute;top:-9px;left:28px;width:16px;height:16px;background:#221a12;border-left:1px solid #3a2d20;border-top:1px solid #3a2d20;transform:rotate(45deg)}#quipt{font-family:Georgia,'Times New Roman',serif;font-style:italic;font-size:20px;line-height:1.4;color:#f5ede0;transition:opacity .18s}.qa{font-size:12px;color:#c9a14a;margin-top:10px;letter-spacing:.5px}.qh{font-size:11px;color:#6b5f4f;margin-top:12px}#imov{position:fixed;inset:0;background:rgba(10,8,6,.94);z-index:60;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:12px;box-sizing:border-box}#imov img{max-width:100%;max-height:calc(100% - 30px);object-fit:contain;border-radius:10px}#imov .imx{color:#9b8f7f;font-size:12px;margin-top:10px}.bmain{letter-spacing:1.5px}.bsub{display:block;font-style:italic;font-size:13px;font-weight:500;opacity:.85;margin-top:4px;letter-spacing:0}body.home{padding-bottom:220px}body.home .dock{position:fixed;left:0;right:0;bottom:0;z-index:20;max-width:520px;margin:0 auto;padding:14px 16px calc(16px + env(safe-area-inset-bottom));background:#17120d;box-shadow:0 -10px 24px rgba(0,0,0,.45);border-radius:18px 18px 0 0;box-sizing:border-box}body.home .dock .btn{padding:32px 18px;font-size:21px;border-radius:16px}body.home .dock .tq input{padding:16px 14px;font-size:17px}body.home .dock .tq button{font-size:17px;padding:0 20px}.wli{display:flex;align-items:center;gap:10px;background:#221a12;border-radius:10px;padding:10px 12px;margin-bottom:8px}.wlt{flex:1;font-size:13px}.wlt b{display:block;color:#e8dcc8}.wlt .muted{font-size:11px}.wls{font-size:18px;font-weight:700}.wlx{background:none;border:0;color:#8a7d6a;font-size:16px;padding:4px 6px}
.dws{text-align:center;font-size:19px;font-weight:700;padding:6px 0 2px}
.sw{display:block;font-size:11px;color:#8a7d6a;margin-top:2px}.dbg{font-size:11px;color:#6b5f4f;text-align:center;margin:16px 0 30px;line-height:1.5}.dbg b{color:#8a7d6a}.fix{display:block;margin:12px auto 0;background:#2a2016;border:1px solid #8a4b12;color:#f0c987;border-radius:999px;padding:9px 16px;font-size:14px;font-weight:600}.fixf{text-align:left;margin-top:12px;background:#1d1711;border:1px solid #3a2d20;border-radius:12px;padding:12px}.fxh{font-size:12px;color:#9b8f7f;margin-bottom:8px}.fixf label{display:block;font-size:11px;color:#9b8f7f;text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px}.fixf input{display:block;width:100%;margin-top:4px;background:#2a2016;border:1px solid #3a2d20;color:#f5ede0;border-radius:8px;padding:9px 10px;font-size:16px;text-transform:none}.rv{font-size:13px;color:#9b8f7f;text-align:center}.rv b{font-size:26px;color:#f5ede0}.ratef input[type=range]{width:100%;accent-color:#d98e2b;margin:6px 0 10px}.ratef textarea{display:block;width:100%;box-sizing:border-box;background:#2a2016;border:1px solid #3a2d20;color:#f5ede0;border-radius:8px;padding:9px 10px;font-size:16px;min-height:60px;margin-bottom:8px;font-family:inherit}.rtk{display:flex;justify-content:space-between;font-size:10px;color:#8a7d6a;margin-top:-8px;margin-bottom:10px}.fxgo{width:100%;background:#d98e2b;border:0;color:#1f1206;border-radius:10px;padding:11px;font-size:15px;font-weight:600;margin-top:4px}
.summary{min-height:59px}.box{display:flex;flex-direction:column;justify-content:center;min-height:104px}.tags{min-height:70px;align-content:flex-start}.tn{min-height:110px}.wait{color:#6b5f4f;font-style:italic;font-weight:400}.bv.wait{font-size:20px}.tag.sk{color:#6b5f4f;min-width:70px;text-align:center}.ol{display:flex;flex-direction:column;gap:6px}.orow{display:flex;align-items:center;gap:12px;background:#221a12;border-radius:10px;padding:9px 12px;min-height:22px}.orow .os{width:14px;text-align:center;flex:none}.ot{font-size:12px;color:#9b8f7f;line-height:1.35}.ot b{display:block;font-size:13px;color:#e8dcc8;font-weight:600}.orow.sk .os,.orow.sk .ot{color:#6b5f4f}
.srch{color:#d9c7a7;font-size:14px;font-weight:600;padding:6px 0;animation:pl 1.6s ease-in-out infinite}.dot{display:inline-block;width:12px;height:12px;margin-right:6px;vertical-align:-1px;border:2px solid #6b5f4f;border-top-color:#d9c7a7;border-radius:50%;animation:sp .9s linear infinite}@keyframes pl{0%,100%{opacity:.55}50%{opacity:1}}@keyframes sp{to{transform:rotate(360deg)}}
.btns{display:flex;gap:10px}.btns label.btn{flex:1;font-size:16px;padding:16px 8px}label.btn.b2{background:#3a2d20}
.cel{display:inline-block;background:#1f3a24;color:#86efac;border-radius:999px;padding:3px 10px;font-size:12px;margin:0 0 10px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px}
.mc{position:relative;background:linear-gradient(160deg,#2a2016 0%,#1c150f 100%);border:1px solid #3a2d20;border-radius:14px;padding:12px 8px 10px;text-align:center;cursor:pointer}
.rk{position:absolute;top:6px;left:8px;font-size:12px;font-weight:700;color:#b5a892}.pr{position:absolute;top:6px;right:8px;font-size:12px;color:#d4c8b5}
.mr{position:relative;width:64px;height:64px;margin:6px auto 4px}.mr svg{transform:rotate(-90deg)}.mr .v{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:700}
.mcf{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.4px;margin-bottom:4px}.mn{font-size:13px;font-weight:700;line-height:1.25}.mm{font-size:11px;color:#b5a892;margin-top:2px}
.bd{display:flex;flex-wrap:wrap;gap:4px;justify-content:center;margin-top:6px}.bd span{font-size:10px;border-radius:999px;padding:2px 7px;background:#2f261a;color:#e8dcc8}.bd .bv1{background:#3b2a07;color:#facc15}.bd .bc{background:#1f3a24;color:#86efac}.bd .br{background:#1e2a3a;color:#93c5fd}
.back{background:none;border:0;color:#b5a892;font-size:14px;padding:8px 0;cursor:pointer}

.dishq{margin:10px 0 0}.dishq button+button{padding:0 12px}.fw{font-size:11px;color:#9b8f7f;margin-top:4px;line-height:1.3}.bd .bf{background:#2f261a}
.fl{display:grid;gap:6px}.flr{display:grid;grid-template-columns:78px 1fr 18px;align-items:center;gap:10px;font-size:13px;color:#e8dcc8}.flb{height:8px;background:#2f261a;border-radius:99px;overflow:hidden}.flb i{display:block;height:100%;background:linear-gradient(90deg,#c9a14a,#d98e2b);border-radius:99px}.flv{text-align:right;color:#9b8f7f;font-size:12px}.bv.sm{font-size:15px;line-height:1.3}.wt .back{background:none;border:0;color:#b5a892;padding:4px 0;font-size:14px;margin-bottom:6px}.wt .card{background:#221a12;border:1px solid #3a2d20;border-radius:16px;padding:16px;margin:12px 0}.wt .sec{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#9b8f7f;margin:22px 0 8px;font-weight:600}.wt .wtn{font-family:Georgia,"Times New Roman",serif;font-size:24px;line-height:1.15;margin-top:4px;color:#f5ede0}.wt .sc{font-family:Georgia,"Times New Roman",serif;font-size:20px;min-width:40px;text-align:right}.wt .ghost{width:100%;border:1px solid #3a2d20;border-radius:12px;padding:12px;background:#2a2016;font-size:15px;margin-top:8px;color:#f5ede0}.wt .tabs5{display:grid;grid-template-columns:repeat(5,1fr);gap:4px;background:#221a12;border:1px solid #3a2d20;border-radius:12px;padding:4px;margin:10px 0}.wt .tabs5 button{background:none;border:0;border-radius:9px;padding:8px 2px;font-size:12px;color:#b5a892}.wt .tabs5 button.on{background:#d98e2b;color:#1f1206;font-weight:700}.wt .pie{width:220px;height:220px;display:block;margin:6px auto}.wt .pie path{cursor:pointer;stroke:#221a12;stroke-width:2}.wt .leg{display:grid;grid-template-columns:14px 1fr 34px 40px;gap:8px;align-items:center;padding:7px 0;border-bottom:1px solid #3a2d20;font-size:14px;cursor:pointer}.wt .leg i{width:12px;height:12px;border-radius:3px;display:block}.wt .crumb{font-size:13px;color:#b5a892;margin:4px 0}.wt .crumb button{background:none;border:0;color:#f0c987;padding:0;font-size:13px;text-decoration:underline}.wt .sl{margin:10px 0}.wt .sl .h{display:flex;justify-content:space-between;font-size:13px;color:#b5a892}.wt .sl .tr{position:relative;height:8px;background:#1c150f;border-radius:4px;margin-top:6px}.wt .sl .d{position:absolute;top:-4px;width:16px;height:16px;border-radius:50%;transform:translateX(-50%);border:2px solid #17120d}.wt .diverge{display:grid;grid-template-columns:70px 1fr 44px;gap:6px 10px;align-items:center;font-size:13px}.wt .pps{font-size:12px;text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}.wt .dv{position:relative;height:10px;background:#1c150f;border-radius:5px}.wt .dv:after{content:"";position:absolute;left:50%;top:-3px;bottom:-3px;width:1px;background:#3a2d20}.wt .dv i{position:absolute;top:0;bottom:0;border-radius:5px}.wt .tni{padding:9px 0;border-bottom:1px solid #3a2d20}.wt .tni b{display:block;font-family:Georgia,"Times New Roman",serif;font-weight:400;font-size:16px}.wt .tni span{font-size:13px;color:#b5a892}.wt .muted{color:#9b8f7f}.wt .small{font-size:13px}.wt .tagc{display:inline-block;background:#2a2016;border:1px solid #3a2d20;border-radius:999px;padding:6px 12px;font-size:13px;margin:0 6px 6px 0}body:not(.home) .navh{display:none}.wt{text-align:left;font-size:15px;line-height:1.45}.wt .card{text-align:left}</style></head><body><div class="hdr"><div class="logo" onclick="goHome()" style="cursor:pointer"><svg width="46" height="46" aria-hidden="true" viewBox="9 8 82 86"><defs><radialGradient id="gwdr" cx="50%" cy="68%" r="62%"><stop offset="0" stop-color="#7a4a1c"/><stop offset=".55" stop-color="#3a2513"/><stop offset="1" stop-color="#1a120b"/></radialGradient><linearGradient id="gddr" gradientUnits="userSpaceOnUse" x1="14" y1="14" x2="86" y2="92"><stop offset="0" stop-color="#f7dc9e"/><stop offset=".5" stop-color="#d4a94e"/><stop offset="1" stop-color="#8a6524"/></linearGradient><linearGradient id="lqdr" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f5b04c"/><stop offset="1" stop-color="#b5600f"/></linearGradient><clipPath id="cpdr"><path d="M32 49 L68 49 L63.5 82.5 Q63.1 86 60 86 L40 86 Q36.9 86 36.5 82.5 Z"/></clipPath><linearGradient id="frdr" x1="0" x2="1"><stop offset="0" stop-color="#fff" stop-opacity=".62"/><stop offset=".3" stop-color="#fff" stop-opacity=".3"/><stop offset=".75" stop-color="#fff" stop-opacity=".26"/><stop offset="1" stop-color="#fff" stop-opacity=".55"/></linearGradient></defs><path d="M23 90 L23 42 A27 27 0 0 1 77 42 L77 90 Z" fill="url(#gwdr)"/><path d="M32 49 L68 49 L63.5 82.5 Q63.1 86 60 86 L40 86 Q36.9 86 36.5 82.5 Z" fill="#2a1d12"/><g clip-path="url(#cpdr)"><path d="M34.19 67 L65.81 67 L63.5 82.5 Q63.1 86 60 86 L40 86 Q36.9 86 36.5 82.5 Z" fill="url(#lqdr)"/><rect x="39.5" y="62.5" width="21" height="21" rx="3.5" transform="rotate(-6 50 73)" fill="#fff" opacity="0.5"/><rect x="0" y="0" width="100" height="100" fill="url(#frdr)"/></g><path d="M32 49 L68 49 L63.5 82.5 Q63.1 86 60 86 L40 86 Q36.9 86 36.5 82.5 Z" fill="none" stroke="#fff8ea" stroke-width="1.6" stroke-linejoin="round" stroke-opacity=".9"/><path d="M32 49 L68 49" stroke="#fff8ea" stroke-width="1.8" stroke-linecap="round"/><path d="M35 53 L37.6 81" stroke="#fff" stroke-opacity=".85" stroke-width="1.8" stroke-linecap="round"/><path d="M23 90 L23 42 A27 27 0 0 1 77 42 L77 90 Z" fill="none" stroke="url(#gddr)" stroke-width="4.2" stroke-linejoin="round"/></svg><div><div class="lw">The Dram Room</div><div class="lt">Sip deliberately.</div></div></div><details class="hm" id="hm" ontoggle="if(this.open){var c=document.getElementById('clink'),w=document.getElementById('wlink');document.getElementById('hmc').textContent=c?c.textContent:'▤ Your bar';document.getElementById('hmw').textContent=w?w.textContent:'★ Wishlist';var l=document.getElementById('hml');if(l&&typeof IDX!=='undefined'&&IDX&&IDX.list)l.textContent='🥃 Whiskeys tasted ('+IDX.list.length+')'}"><summary aria-label="Menu">☰</summary><div class="hmp"><label class="hmi hms" for="z">📷 SNAP IT</label><button class="hmi" id="hml" onclick="showList()">🥃 Whiskeys tasted</button><button class="hmi" onclick="showTaste()">◔ Your taste</button><button class="hmi" id="hmc" onclick="showCellar()">▤ Your bar</button><button class="hmi" id="hmw" onclick="showWish()">★ Wishlist</button><button class="hmi" onclick="showAch()">🏆 Achievements</button></div></details><script>(function(){var d=document.getElementById('hm');if(!d)return;document.addEventListener('click',function(e){if(d.open&&(!d.contains(e.target)||(e.target.closest&&e.target.closest('.hmi'))))d.open=false},true)})();</script><script>
// ---- Achievements (shared engine; each app supplies achDefs() and ACH_LEVELS) ----
var ACH_TIER=[['Bronze','#b07a45'],['Silver','#b8c0c8'],['Gold','#e2b33c'],['Platinum','#8fd3cf'],['Emerald','#5fc98a'],['Ruby','#e0607a'],['Diamond','#b9a7f5']];
var ACH_ROMAN=['I','II','III','IV','V','VI','VII'];
var ACH_LAST=null,ACH_T=null,ACH_BOOT=Date.now();
function achLs(k,d){try{return JSON.parse(localStorage.getItem(k)||'null')||d}catch(e){return d}}
function achLsSet(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function achEsc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function achNum(n){return Number(n).toLocaleString('en-US')}
function achDay(x){if(x==null||x==='')return null;var d;if(typeof x==='number')d=new Date(x);else{var s=String(x);d=/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(s)?new Date(s+'T12:00:00'):new Date(s)}
  if(isNaN(d))return null;return Math.floor((d.getTime()-d.getTimezoneOffset()*60000)/86400000)}
function achDays(list){var m={};list.forEach(function(x){var k=achDay(x);if(k!=null)m[k]=(m[k]||0)+1});return m}
function achStreak(m){var ks=Object.keys(m).map(Number).sort(function(a,b){return a-b}),best=0,run=0,prev=null;ks.forEach(function(k){run=(prev!=null&&k===prev+1)?run+1:1;if(run>best)best=run;prev=k});return best}
function achMaxDay(m){var b=0;Object.keys(m).forEach(function(k){if(m[k]>b)b=m[k]});return b}
function achWeeks(m){var w={};Object.keys(m).forEach(function(k){w[Math.floor((Number(k)+3)/7)]=1});return Object.keys(w).length}
function achCount(list,fn){var n=0;list.forEach(function(x){if(fn(x))n++});return n}
function achUniq(list,fn){var m={};list.forEach(function(x){var k=fn(x);if(k!=null&&k!=='')m[String(k).toLowerCase()]=1});return Object.keys(m).length}
function achCompute(){var D;try{D=achDefs()}catch(e){return null}if(!D)return null;
  var pts=0,max=0,got=0;D.forEach(function(a){var v=Number(a.v)||0,t=0;a.t.forEach(function(x,i){if(v>=x)t=i+1});a.tier=t;a.val=v;a.next=t<a.t.length?a.t[t]:null;a.prev=t?a.t[t-1]:0;
    a.frac=a.next==null?1:Math.max(0,Math.min(1,v/a.next));pts+=t;max+=a.t.length;if(t)got++});
  var L=ACH_LEVELS,f=max?pts/max:0,li=0;L.forEach(function(l,i){if(f>=l[0])li=i});
  var nx=L[li+1],lp=Math.ceil(L[li][0]*max),np=nx?Math.ceil(nx[0]*max):max;
  return {defs:D,pts:pts,max:max,got:got,level:li,lname:L[li][1],licon:L[li][2],nextName:nx?nx[1]:null,lfrac:nx?(pts-lp)/Math.max(1,np-lp):1,toNext:nx?np-pts:0}}
// Remember when each tier was first reached; announce new ones (first run just records what you already have)
function achRefresh(){var r=achCompute();if(!r)return;ACH_LAST=r;var S=achLs('ach_v1',null),first=!S,now=Date.now(),fresh=[];S=S||{seen:now,u:{}};
  r.defs.forEach(function(a){var o=S.u[a.id]||{tier:0,t:{}};if(a.tier>o.tier){for(var i=o.tier+1;i<=a.tier;i++)o.t[i]=first?0:now;if(!first)fresh.push(a);o.tier=a.tier}S.u[a.id]=o});
  achLsSet('ach_v1',S);achBtn();if(fresh.length)achToast(fresh)}
function achSoon(){clearTimeout(ACH_T);var wait=Math.max(1200,6000-(Date.now()-ACH_BOOT));ACH_T=setTimeout(achRefresh,achLs('ach_v1',null)?1200:wait)}
function achBtnInner(){var r=ACH_LAST,S=achLs('ach_v1',null);if(!r||!S){var c=null;try{c=localStorage.getItem('ach_btn')}catch(e){}return c||'<span>🏆 Achievements</span>'}var nw=0;Object.keys(S.u).forEach(function(k){var t=S.u[k].t;Object.keys(t).forEach(function(i){if(t[i]>S.seen)nw++})});
  return '<span>🏆 Achievements</span><span class="acbn">Level '+(r.level+1)+' · '+achEsc(r.lname)+' · '+r.got+' of '+r.defs.length+' badges</span>'+(nw?'<span class="acdot"></span>':'')}
function achBtn(){var b=document.getElementById('achb'),h=achBtnInner();if(b)b.innerHTML=h;if(ACH_LAST)try{localStorage.setItem('ach_btn',h)}catch(e){}}document.addEventListener('DOMContentLoaded',function(){achBtn()});
function achToast(list){var a=list[list.length-1],e=document.createElement('div');e.className='actoast';
  e.innerHTML='<span class="acti">'+achMedal(a,false,44)+'</span><span><b>Achievement unlocked</b><br>'+achEsc(a.nm)+(a.t.length>1?' '+ACH_ROMAN[a.tier-1]:'')+(list.length>1?' <span class="acmu">+'+(list.length-1)+' more</span>':'')+'</span>';
  e.onclick=function(){e.remove();achOpen()};document.body.appendChild(e);setTimeout(function(){e.classList.add('acin')},20);setTimeout(function(){e.remove()},5200)}
function achMedal(a,big,px){var t=a.tier,one=a.t.length===1,lk=!t,c=t?(one?'#e2b33c':ACH_TIER[Math.min(t,7)-1][1]):'#4a3c2e',sz=px||(big?64:56),k='acc'+(++ACH_UID),art=ACH_ART[a.secret&&!t?'secret':a.id]||'';
  return '<div class="acm" style="width:'+sz+'px;height:'+sz+'px"><svg width="'+sz+'" height="'+sz+'" viewBox="0 0 64 64">'+achSvg(art,c,lk,k)+'</svg>'+(t&&!one&&!px?'<i class="acr">'+ACH_ROMAN[t-1]+'</i>':'')+'</div>'}
function achRow(a,S){var t=a.tier,o=S.u[a.id]||{t:{}},when=o.t[t],isNew=t&&when&&when>S.seen,hid=a.secret&&!t;
  var gn=a.next==null?a.t[a.t.length-1]:a.next,goal=hid?'Keep exploring to find this one.':(a.next==null&&a.t.length>1?'Maxed out. ':'')+a.d.replace('{n}',achNum(gn)).replace(/[{]s[}]/g,gn===1?'':'s');
  var pips='';for(var i=0;i<a.t.length;i++)pips+='<i class="'+(i<t?'on':'')+'" style="'+(i<t?'background:'+ACH_TIER[i][1]:'')+'"></i>';
  return '<div class="acrow'+(t?'':' acoff')+'">'+achMedal(a)+'<div class="acb"><div class="acn">'+(hid?'Secret':achEsc(a.nm))+(t?' <span class="actn" style="color:'+(a.t.length===1?'#e2b33c':ACH_TIER[Math.min(t,7)-1][1])+'">'+(a.t.length===1?'Earned':ACH_TIER[Math.min(t,7)-1][0])+'</span>':'')+(isNew?' <span class="acnew">NEW</span>':'')+'</div>'+
    (hid||!ACH_TAG[a.id]?'':'<div class="actg">'+achEsc(ACH_TAG[a.id])+'</div>')+'<div class="acd">'+achEsc(goal)+'</div>'+(a.next!=null&&!hid?'<div class="acbar"><span style="width:'+Math.round(a.frac*100)+'%"></span></div><div class="acv">'+achNum(Math.min(a.val,a.next))+' / '+achNum(a.next)+'</div>':'')+
    (hid?'':'<div class="acp">'+pips+'</div>')+'</div></div>'}
function achHtml(){var r=achCompute();if(!r)return '<div class="acwrap"><div class="acd">Your data is still loading. Try again in a moment.</div></div>';ACH_LAST=r;
  var S=achLs('ach_v1',{seen:0,u:{}}),L=ACH_LEVELS,h='<div class="acwrap"><div class="achd"><div class="aclv">'+r.licon+'</div><div class="acb"><div class="acsub">Level '+(r.level+1)+' of '+L.length+'</div><div class="aclname">'+achEsc(r.lname)+'</div>'+
    '<div class="acbar acbig"><span style="width:'+Math.round(r.lfrac*100)+'%"></span></div><div class="acv">'+(r.nextName?r.toNext+' more tier'+(r.toNext===1?'':'s')+' to '+achEsc(r.nextName):'Top level reached')+'</div></div></div>'+
    '<div class="acstats"><div><b>'+r.got+'</b><span>of '+r.defs.length+' badges</span></div><div><b>'+r.pts+'</b><span>of '+r.max+' tiers</span></div><div><b>'+achCount(r.defs,function(a){return a.tier===a.t.length})+'</b><span>maxed out</span></div></div>';
  var near=r.defs.filter(function(a){return a.next!=null&&!(a.secret&&!a.tier)&&a.val>0}).sort(function(a,b){return b.frac-a.frac}).slice(0,3);
  if(near.length)h+='<div class="acsec">Almost there</div>'+near.map(function(a){return achRow(a,S)}).join('');
  var cats=[];r.defs.forEach(function(a){if(cats.indexOf(a.cat)<0)cats.push(a.cat)});
  cats.forEach(function(c){var A=r.defs.filter(function(a){return a.cat===c});h+='<div class="acsec">'+achEsc(c)+' <span class="acmu">'+achCount(A,function(a){return a.tier})+'/'+A.length+'</span></div>'+A.map(function(a){return achRow(a,S)}).join('')});
  h+='<div class="acfoot">Tiers go Bronze, Silver, Gold, Platinum, Emerald, Ruby, Diamond.</div></div>';
  S.seen=Date.now();achLsSet('ach_v1',S);setTimeout(achBtn,0);return h}
var ACH_ART={logged:'<g transform="translate(0 0) scale(1)"><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="#2a1d12"/><path d="M21.5 43H42.5L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="url(#dlq)"/><rect x="25.5" y="38" width="13" height="13" rx="2.5" transform="rotate(-6 32 44)" fill="#fff" opacity=".45"/><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="url(#dfr)"/><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="none" stroke="#fff8ea" stroke-width="1.2" stroke-opacity=".9"/><path d="M22.6 33L24.4 55" stroke="#fff" stroke-opacity=".8" stroke-width="1.3" stroke-linecap="round"/></g><path d="M15 16v8M18 16v8M21 16v8M24 16v8M13.5 22l12-4" stroke="#fff8ea" stroke-width="1.1" stroke-linecap="round" opacity=".55"/>',full:'<path d="M10 58H54V64H10Z" fill="url(#dwd)"/><path d="M10 58H54" stroke="#e8c79a" stroke-width=".8" opacity=".6"/><path d="M24 58V48q0-4 4-4h8q4 0 4 4v10z" fill="#1d1a2a"/><path d="M26 44v-3h12v3" fill="#1d1a2a"/><path d="M24 58V48q0-4 4-4h8q4 0 4 4v10z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".6"/><path d="M26 52h12" stroke="#6b4a9b" stroke-width="3"/><path d="M48 10C38 14 31 25 30 41c6-6 15-16 18-31z" fill="#f4efe4"/><path d="M48 10C41 20 35 30 30.5 40" stroke="#cfc6b4" stroke-width="1" fill="none"/><path d="M30 41l-1 5" stroke="url(#dgg)" stroke-width="2" stroke-linecap="round"/>',photos:'<rect x="13" y="27" width="38" height="24" rx="4" fill="#2b2724"/><path d="M24 27l3-5h10l3 5z" fill="#2b2724"/><rect x="13" y="31" width="38" height="4" fill="url(#dgg)" opacity=".8"/><circle cx="32" cy="39" r="9" fill="url(#dgg)"/><circle cx="32" cy="39" r="7" fill="#101418"/><circle cx="32" cy="39" r="4.4" fill="#1f3d52"/><circle cx="29.6" cy="36.6" r="1.8" fill="#fff" opacity=".7"/><rect x="42" y="24" width="6" height="3" rx="1" fill="#e8e2d6"/><rect x="13" y="27" width="38" height="24" rx="4" fill="url(#dfr)" opacity=".5"/><path d="M46 13l0.8999999999999999 2.0999999999999996 2.0999999999999996 0.8999999999999999-2.0999999999999996 0.8999999999999999-0.8999999999999999 2.0999999999999996-0.8999999999999999-2.0999999999999996-2.0999999999999996-0.8999999999999999 2.0999999999999996-0.8999999999999999z" fill="#ffe9a8"/>',countries:'<path d="M22 58h20l-3-5H25z" fill="url(#dgg)"/><path d="M32 53v-4" stroke="url(#dgg)" stroke-width="2.4"/><path d="M17 33a15 15 0 0 0 30 0" stroke="url(#dgg)" stroke-width="1.8" fill="none"/><circle cx="32" cy="33" r="12.5" fill="url(#dsea)"/><path d="M22 28q4-4 8-1q2 3-2 5q-3 1-2 6q-4-2-4-10zM34 23q6 0 8 5q-3 2-6 0q-2 1-2-5zM35 36q5-1 7 3q-1 5-5 6q-2-4-1-6q-2-2-1-3z" fill="#8fb36a"/><circle cx="32" cy="33" r="12.5" fill="url(#dfr)" opacity=".7"/><path d="M24 25q4-4 9-4" stroke="#fff" stroke-width="1.4" opacity=".6" fill="none" stroke-linecap="round"/>',scot:'<path d="M16 12V60" stroke="url(#dwd)" stroke-width="2.6" stroke-linecap="round"/><circle cx="16" cy="11" r="1.8" fill="url(#dgg)"/><path d="M17 14q9-3 18 0t18 0v22q-9 3-18 0t-18 0z" fill="#1f5fa8"/><path d="M18 15l34 20M52 15L18 35" stroke="#f4efe4" stroke-width="3.6"/><path d="M17 14q9-3 18 0t18 0v22q-9 3-18 0t-18 0z" fill="url(#dfr)" opacity=".55"/>',styles:'<circle cx="32" cy="36" r="17" fill="url(#dgg)"/><circle cx="32" cy="36" r="13.5" fill="#f1e6cf"/><path d="M32 23.5v3M32 45.5v3M19.5 36h3M41.5 36h3" stroke="#3a2a1a" stroke-width="1.2"/><path d="M32 25l4 11h-8z" fill="#b5322f"/><path d="M32 47l-4-11h8z" fill="#3a4a5a"/><circle cx="32" cy="36" r="1.8" fill="url(#dgg)"/><circle cx="32" cy="36" r="13.5" fill="url(#dfr)" opacity=".6"/><circle cx="32" cy="18" r="2.4" fill="none" stroke="url(#dgg)" stroke-width="1.6"/>',dist:'<path d="M10 58H54V64H10Z" fill="url(#dwd)"/><path d="M10 58H54" stroke="#e8c79a" stroke-width=".8" opacity=".6"/><path d="M15 58Q12 42 25 38Q28 37 28 32H36Q36 37 39 38Q52 42 49 58Z" fill="url(#dcu)"/><path d="M29 32Q29 18 37 16L50 20V34" stroke="url(#dcu)" stroke-width="3.4" fill="none" stroke-linecap="round"/><path d="M19 46q2-5 8-7" stroke="#ffd2a8" stroke-width="1.6" opacity=".7" fill="none" stroke-linecap="round"/><path d="M50 34v4" stroke="#b8642e" stroke-width="2"/><rect x="47" y="38" width="6" height="5" rx="1" fill="url(#dcu)"/>',age:'<rect x="20" y="12" width="24" height="4" rx="1.5" fill="url(#dwd)"/><rect x="20" y="54" width="24" height="4" rx="1.5" fill="url(#dwd)"/><path d="M23 16q0 11 9 17q9-6 9-17zM23 54q0-11 9-17q9 6 9 17z" fill="url(#dfr)" stroke="#fff8ea" stroke-width="1.1" stroke-opacity=".85"/><path d="M26 21h12q-2 6-6 9q-4-3-6-9z" fill="url(#dlq)"/><path d="M32 33v12" stroke="#f5b04c" stroke-width="1"/><path d="M25 54q2-7 7-8q5 1 7 8z" fill="url(#dlq)"/><path d="M25 19l1 8" stroke="#fff" stroke-width="1" opacity=".7" stroke-linecap="round"/>',peat:'<filter id="dbl"><feGaussianBlur stdDeviation="1"/></filter><path d="M28 30q-5-6 0-11t0-11M35 29q-4-5 1-9t0-10M31 28q3-4-1-8" stroke="#cfc6bc" stroke-width="2.6" fill="none" stroke-linecap="round" opacity=".7" filter="url(#dbl)"/><g transform="translate(0 0) scale(1)"><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="#2a1d12"/><path d="M21.5 43H42.5L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="url(#dlq)"/><rect x="25.5" y="38" width="13" height="13" rx="2.5" transform="rotate(-6 32 44)" fill="#fff" opacity=".45"/><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="url(#dfr)"/><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="none" stroke="#fff8ea" stroke-width="1.2" stroke-opacity=".9"/><path d="M22.6 33L24.4 55" stroke="#fff" stroke-opacity=".8" stroke-width="1.3" stroke-linecap="round"/></g>',sherry:'<path d="M23 14Q21 26 25 31Q28 34 32 34Q36 34 39 31Q43 26 41 14Z" fill="#2a1d12"/><path d="M22.6 22H41.4Q41.8 27 39 31Q36 34 32 34Q28 34 25 31Q22.2 27 22.6 22Z" fill="url(#drb)"/><path d="M23 14Q21 26 25 31Q28 34 32 34Q36 34 39 31Q43 26 41 14Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width="1.1" stroke-opacity=".85"/><path d="M32 34V53" stroke="#fff8ea" stroke-width="1.8" opacity=".85"/><ellipse cx="32" cy="55" rx="8" ry="2" fill="#fff8ea" opacity=".85"/><path d="M25 17l.8 9" stroke="#fff" stroke-width="1.2" opacity=".7" stroke-linecap="round"/>',sea:'<path d="M8 46q6-22 24-24q14-1 16 10q-8-6-14 0q10 0 12 10q-6-4-10 0z" fill="url(#dsea)"/><path d="M20 30q6-5 14-4" stroke="#cfeef6" stroke-width="1.8" fill="none" stroke-linecap="round"/><path d="M8 48q7-4 13 0t13 0 13 0 13 0v14H8z" fill="#1f4f63"/><path d="M8 52q7-4 13 0t13 0 13 0 13 0" stroke="#9fd0e0" stroke-width="1" fill="none" opacity=".7"/><circle cx="46" cy="26" r="1.4" fill="#fff"/><circle cx="50" cy="31" r="1" fill="#fff"/><circle cx="44" cy="21" r="1" fill="#fff"/>',palette:'<path d="M32 17c-13 0-21 8-21 18s8 17 16 17c4 0 4-4 3-6s0-5 4-5h6c7 0 11-5 11-10c0-8-8-14-19-14z" fill="url(#dwd)"/><circle cx="21" cy="33" r="3" fill="#b5322f"/><circle cx="28" cy="25" r="3" fill="#f5b04c"/><circle cx="38" cy="25" r="3" fill="#8fb36a"/><circle cx="44" cy="32" r="3" fill="#3f8fb0"/><circle cx="21" cy="42" r="3" fill="#8a6ab8"/><path d="M47 12l-10 22" stroke="url(#dgg)" stroke-width="2.4" stroke-linecap="round"/><path d="M37 34l-2 4 3-1z" fill="#b5322f"/>',top:'<ellipse cx="32" cy="55" rx="17" ry="4" fill="#5a1626"/><path d="M15 55q0-5 17-5t17 5" fill="#7a1f33"/><path d="M17 47L14 24l10 8 8-13 8 13 10-8-3 23z" fill="url(#dgg)"/><rect x="17" y="46" width="30" height="5" rx="1.5" fill="url(#dgg)"/><circle cx="32" cy="38" r="2.6" fill="#b5322f"/><circle cx="24" cy="41" r="1.8" fill="#3f8fb0"/><circle cx="40" cy="41" r="1.8" fill="#3f8fb0"/><path d="M44 13l0.8999999999999999 2.0999999999999996 2.0999999999999996 0.8999999999999999-2.0999999999999996 0.8999999999999999-0.8999999999999999 2.0999999999999996-0.8999999999999999-2.0999999999999996-2.0999999999999996-0.8999999999999999 2.0999999999999996-0.8999999999999999z" fill="#ffe9a8"/><path d="M18 16l0.6 1.4 1.4 0.6-1.4 0.6-0.6 1.4-0.6-1.4-1.4-0.6 1.4-0.6z" fill="#ffe9a8"/>',perfect:'<filter id="dgl"><feGaussianBlur stdDeviation="1.6"/></filter><text x="32" y="44" text-anchor="middle" font-family="Georgia,serif" font-style="italic" font-weight="700" font-size="21" fill="#f5b04c" filter="url(#dgl)" opacity=".8">100</text><text x="32" y="44" text-anchor="middle" font-family="Georgia,serif" font-style="italic" font-weight="700" font-size="21" fill="url(#dgg)">100</text><path d="M16 49q16 4 32-1" stroke="url(#dgg)" stroke-width="1.8" fill="none" stroke-linecap="round"/><path d="M48 21.4l0.78 1.8199999999999998 1.8199999999999998 0.78-1.8199999999999998 0.78-0.78 1.8199999999999998-0.78-1.8199999999999998-1.8199999999999998-0.78 1.8199999999999998-0.78z" fill="#ffe9a8"/>',tough:'<circle cx="30" cy="34" r="11" fill="url(#dfr)"/><circle cx="30" cy="34" r="11" fill="none" stroke="url(#dgg)" stroke-width="3"/><path d="M24 29q3-3 7-3" stroke="#fff" stroke-width="1.4" opacity=".7" fill="none" stroke-linecap="round"/><path d="M40 40q8 6 6 18" stroke="url(#dgg)" stroke-width="1.2" stroke-dasharray="2 1.4" fill="none"/><path d="M18 18q8-8 18-3" stroke="#fff8ea" stroke-width="3" fill="none" stroke-linecap="round"/>',gem:'<path d="M14 30l8-10h20l8 10-18 24z" fill="#8fd3e8"/><path d="M14 30h36L32 54z" fill="#4fa6c4"/><path d="M22 20l4 10 6-10 6 10 4-10M26 30l6 24 6-24" stroke="#e8f8ff" stroke-width="1" fill="none"/><path d="M14 30l8-10h20l8 10-18 24z" fill="url(#dfr)" opacity=".5"/><path d="M46 12.6l1.02 2.38 2.38 1.02-2.38 1.02-1.02 2.38-1.02-2.38-2.38-1.02 2.38-1.02z" fill="#fff"/><path d="M18 44l0.6 1.4 1.4 0.6-1.4 0.6-0.6 1.4-0.6-1.4-1.4-0.6 1.4-0.6z" fill="#fff"/>',streak:'<filter id="dgb"><feGaussianBlur stdDeviation="2"/></filter><path d="M36 12L19 37h11l-4 19 18-26H33z" fill="#f5b04c" filter="url(#dgb)" opacity=".8"/><path d="M36 12L19 37h11l-4 19 18-26H33z" fill="url(#dgg)" stroke="#fff3c8" stroke-width=".8"/>',flight:'<path d="M11 47H53V52H11Z" fill="url(#dwd)"/><path d="M16.6 30Q15.6 39 20 42Q24.4 39 23.4 30Q22 27 22.2 22H17.8Q18 27 16.6 30Z" fill="#2a1d12"/><path d="M16 35H24Q23.6 40 20 41.5Q16.4 40 16 35Z" fill="#f5c56c"/><path d="M16.6 30Q15.6 39 20 42Q24.4 39 23.4 30Q22 27 22.2 22H17.8Q18 27 16.6 30Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".85"/><path d="M20 42v4M17 46.5h6" stroke="#fff8ea" stroke-width="1.2" opacity=".85"/><path d="M28.6 30Q27.6 39 32 42Q36.4 39 35.4 30Q34 27 34.2 22H29.8Q30 27 28.6 30Z" fill="#2a1d12"/><path d="M28 35H36Q35.6 40 32 41.5Q28.4 40 28 35Z" fill="#e8962e"/><path d="M28.6 30Q27.6 39 32 42Q36.4 39 35.4 30Q34 27 34.2 22H29.8Q30 27 28.6 30Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".85"/><path d="M32 42v4M29 46.5h6" stroke="#fff8ea" stroke-width="1.2" opacity=".85"/><path d="M40.6 30Q39.6 39 44 42Q48.4 39 47.4 30Q46 27 46.2 22H41.8Q42 27 40.6 30Z" fill="#2a1d12"/><path d="M40 35H48Q47.6 40 44 41.5Q40.4 40 40 35Z" fill="#a8521a"/><path d="M40.6 30Q39.6 39 44 42Q48.4 39 47.4 30Q46 27 46.2 22H41.8Q42 27 40.6 30Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".85"/><path d="M44 42v4M41 46.5h6" stroke="#fff8ea" stroke-width="1.2" opacity=".85"/>',weeks:'<rect x="16" y="20" width="32" height="34" rx="3" fill="#f1e6cf"/><path d="M16 23q0-3 3-3h26q3 0 3 3v7H16z" fill="#8e1c2e"/><rect x="22" y="15" width="3" height="8" rx="1.5" fill="url(#dgg)"/><rect x="39" y="15" width="3" height="8" rx="1.5" fill="url(#dgg)"/><path d="M24 41l5 5 11-11" stroke="#b5600f" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="16" y="20" width="32" height="34" rx="3" fill="url(#dfr)" opacity=".4"/>',serve:'<path d="M16 34l14-7 14 7-14 7z" fill="#eaf8fd" opacity=".9"/><path d="M16 34v15l14 7V41z" fill="#bfe6f2" opacity=".85"/><path d="M44 34v15l-14 7V41z" fill="#8fc7dc" opacity=".85"/><path d="M34 22l8-4 8 4-8 4z" fill="#eaf8fd" opacity=".9"/><path d="M34 22v8l8 4v-8z" fill="#bfe6f2" opacity=".85"/><path d="M50 22v8l-8 4v-8z" fill="#8fc7dc" opacity=".85"/><path d="M19 36l4 2" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/><path d="M20 17.4l0.78 1.8199999999999998 1.8199999999999998 0.78-1.8199999999999998 0.78-0.78 1.8199999999999998-0.78-1.8199999999999998-1.8199999999999998-0.78 1.8199999999999998-0.78z" fill="#fff"/><circle cx="49" cy="44" r="1.6" fill="#cfeef6"/><circle cx="52" cy="49" r="1" fill="#cfeef6"/>',bar:'<path d="M10 58H54V64H10Z" fill="url(#dwd)"/><path d="M10 58H54" stroke="#e8c79a" stroke-width=".8" opacity=".6"/><path d="M15 58V40Q15 35 18.4 33V26H21.6V33Q25 35 25 40V58Z" fill="#2a1d12"/><path d="M15.8 58V46H24.2V58Z" fill="url(#dlq)" opacity=".9"/><rect x="15.6" y="48" width="8.8" height="9" fill="#e9dcc3" opacity=".9"/><path d="M15 58V40Q15 35 18.4 33V26H21.6V33Q25 35 25 40V58Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".7"/><rect x="18" y="24" width="4" height="4" fill="url(#dgg)"/><path d="M26.4 58V32Q26.4 27 30.4 25V18H33.6V25Q37.6 27 37.6 32V58Z" fill="#2a1d12"/><path d="M27.2 58V38H36.800000000000004V58Z" fill="#8a4512" opacity=".9"/><rect x="27.0" y="40" width="10.0" height="9" fill="#e9dcc3" opacity=".9"/><path d="M26.4 58V32Q26.4 27 30.4 25V18H33.6V25Q37.6 27 37.6 32V58Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".7"/><rect x="30" y="16" width="4" height="4" fill="url(#dgg)"/><path d="M39.4 58V42Q39.4 37 42.4 35V28H45.6V35Q48.6 37 48.6 42V58Z" fill="#2a1d12"/><path d="M40.199999999999996 58V48H47.800000000000004V58Z" fill="#d9a04a" opacity=".9"/><rect x="40.0" y="50" width="7.999999999999999" height="9" fill="#e9dcc3" opacity=".9"/><path d="M39.4 58V42Q39.4 37 42.4 35V28H45.6V35Q48.6 37 48.6 42V58Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width=".8" stroke-opacity=".7"/><rect x="42" y="26" width="4" height="4" fill="url(#dgg)"/>',opened:'<path d="M23 34V24q0-9 9-9t9 9" stroke="#b8c0c8" stroke-width="4" fill="none" stroke-linecap="round" transform="rotate(-28 41 24)"/><rect x="18" y="33" width="28" height="22" rx="4" fill="url(#dgg)"/><circle cx="32" cy="42" r="3" fill="#5a3a0a"/><path d="M32 44v6" stroke="#5a3a0a" stroke-width="2.6" stroke-linecap="round"/><path d="M21 37q2-2 6-2" stroke="#fff" stroke-width="1.4" opacity=".6" fill="none" stroke-linecap="round"/>',finish:'<g transform="rotate(-62 36 22)"><path d="M30 34V22q0-4 3-5v-7h4v7q3 1 3 5v12z" fill="#3a2a1a" stroke="#fff8ea" stroke-width="1" stroke-opacity=".7"/><rect x="30" y="24" width="10" height="7" fill="#e9dcc3" opacity=".9"/></g><path d="M25.5 33q2.4 3.6 2.4 5.2a2.4 2.4 0 0 1-4.8 0q0-1.6 2.4-5.2z" fill="#f5b04c"/><g transform="translate(4 6) scale(0.85)"><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="#2a1d12"/><path d="M21.5 43H42.5L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="url(#dlq)"/><rect x="25.5" y="38" width="13" height="13" rx="2.5" transform="rotate(-6 32 44)" fill="#fff" opacity=".45"/><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="url(#dfr)"/><path d="M20 30H44L41 55Q40.7 58 38 58H26Q23.3 58 23 55Z" fill="none" stroke="#fff8ea" stroke-width="1.2" stroke-opacity=".9"/><path d="M22.6 33L24.4 55" stroke="#fff" stroke-opacity=".8" stroke-width="1.3" stroke-linecap="round"/></g>',wish:'<filter id="dsb"><feGaussianBlur stdDeviation="2.2"/></filter><path d="M32 15l4.8 11 12 1-9 8 2.8 12L32 41l-10.6 6 2.8-12-9-8 12-1z" fill="#f5b04c" filter="url(#dsb)" opacity=".7"/><path d="M32 15l4.8 11 12 1-9 8 2.8 12L32 41l-10.6 6 2.8-12-9-8 12-1z" fill="url(#dgg)" stroke="#fff3c8" stroke-width=".8" stroke-linejoin="round"/><path d="M18 16l0.6 1.4 1.4 0.6-1.4 0.6-0.6 1.4-0.6-1.4-1.4-0.6 1.4-0.6z" fill="#fff"/><path d="M48 48.2l0.54 1.26 1.26 0.54-1.26 0.54-0.54 1.26-0.54-1.26-1.26-0.54 1.26-0.54z" fill="#fff"/>',smoke:'<filter id="dsm"><feGaussianBlur stdDeviation="1.2"/></filter><path d="M14 54H50V57H14Z" fill="url(#dwd)"/><path d="M16 54A16 16 0 0 1 48 54Z" fill="#cfc6bc" opacity=".35"/><path d="M22 50q-2-6 4-8t2-9M34 50q-3-7 3-9t1-8" stroke="#e6e1d8" stroke-width="3" fill="none" stroke-linecap="round" opacity=".7" filter="url(#dsm)"/><path d="M16 54A16 16 0 0 1 48 54Z" fill="url(#dfr)" stroke="#fff8ea" stroke-width="1" stroke-opacity=".8"/><circle cx="32" cy="36" r="2" fill="url(#dgg)"/><path d="M21 46q2-6 7-8" stroke="#fff" stroke-width="1.2" opacity=".6" fill="none" stroke-linecap="round"/>',deep:'<path d="M38 40l11 11" stroke="url(#dwd)" stroke-width="5.4" stroke-linecap="round"/><circle cx="29" cy="31" r="12.5" fill="url(#dfr)"/><circle cx="29" cy="31" r="12.5" fill="none" stroke="url(#dgg)" stroke-width="3.2"/><path d="M22 26q3-5 8-5" stroke="#fff" stroke-width="1.6" opacity=".7" fill="none" stroke-linecap="round"/><path d="M25 34q4 2 8 0" stroke="#f5b04c" stroke-width="1.4" opacity=".7" fill="none"/>',islay:'<radialGradient id="dbm" cx="0" cy=".5" r="1"><stop offset="0" stop-color="#ffe9a8" stop-opacity=".7"/><stop offset="1" stop-color="#ffe9a8" stop-opacity="0"/></radialGradient><path d="M33 24L58 14V34Z" fill="url(#dbm)"/><path d="M10 34q8-6 14-2q6-6 14-1" fill="#5a5f66" opacity=".7"/><path d="M28 50l2-22h5l2 22z" fill="#f4efe4"/><path d="M28.6 43h7.8M29.3 36h6.4" stroke="#b5322f" stroke-width="3"/><path d="M29 28h7l-3.5-4z" fill="#b5322f"/><circle cx="32.5" cy="26.5" r="1.8" fill="#ffe9a8"/><path d="M22 52q4-4 10-3q6-1 10 3z" fill="#3a2a1c"/><path d="M8 55q5-3 10 0t10 0 10 0 10 0 10 0v10H8z" fill="#1f4f63"/><path d="M8 58q5-3 10 0t10 0 10 0 10 0 10 0" stroke="#9fd0e0" stroke-width="1" fill="none" opacity=".7"/>',secret:'<filter id="dqg"><feGaussianBlur stdDeviation="1.8"/></filter><text x="32" y="48" text-anchor="middle" font-family="Georgia,serif" font-style="italic" font-weight="700" font-size="30" fill="#f5b04c" filter="url(#dqg)" opacity=".7">?</text><text x="32" y="48" text-anchor="middle" font-family="Georgia,serif" font-style="italic" font-weight="700" font-size="30" fill="url(#dgg)">?</text>'};
var ACH_TAG={logged:'One more for the ledger.',full:'Every dram deserves a backstory.',photos:'Pics or it didn’t pour.',countries:'Spelled with or without the e.',scot:'Speyside, Highlands and beyond.',styles:'Bourbon, rye, malt, repeat.',dist:'Every still has a story.',age:'Good things come to those who wait. Decades, ideally.',peat:'Tastes like a campfire won an argument.',sherry:'Dried fruit, dark chocolate, no apologies.',sea:'Salt spray in a glass.',palette:'Every flavor on the wheel.',top:'Reserved for the good stuff.',perfect:'Not a drop out of place.',tough:'Hype doesn’t impress you.',gem:'Found it before the crowd.',streak:'Nightcap, nightly.',flight:'A tasting, technically.',weeks:'Your usual?',serve:'Neat is a choice, not a rule.',bar:'The bar is open.',opened:'No point saving it forever.',finish:'Gone, but never forgotten.',wish:'One day, that bottle.',smoke:'Where there’s smoke, there’s a dram.',deep:'Down the cask-hole.',islay:'Smoke, salt and stormy weather.'};
var ACH_UID=0;
var ACH_DEFS='<radialGradient id="dgw" cx="50%" cy="68%" r="62%"><stop offset="0" stop-color="#7a4a1c"/><stop offset=".55" stop-color="#3a2513"/><stop offset="1" stop-color="#1a120b"/></radialGradient><linearGradient id="dlq" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f5b04c"/><stop offset="1" stop-color="#b5600f"/></linearGradient><linearGradient id="dfr" x1="0" x2="1"><stop offset="0" stop-color="#fff" stop-opacity=".5"/><stop offset=".3" stop-color="#fff" stop-opacity=".18"/><stop offset=".75" stop-color="#fff" stop-opacity=".15"/><stop offset="1" stop-color="#fff" stop-opacity=".45"/></linearGradient><linearGradient id="dgg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f7dc9e"/><stop offset=".5" stop-color="#d4a94e"/><stop offset="1" stop-color="#8a6524"/></linearGradient><linearGradient id="dcu" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f0a36a"/><stop offset=".5" stop-color="#b8642e"/><stop offset="1" stop-color="#6e3414"/></linearGradient><linearGradient id="dwd" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8a5a2e"/><stop offset="1" stop-color="#4a2c14"/></linearGradient><linearGradient id="drb" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#d98e2b"/><stop offset="1" stop-color="#5a0f1a"/></linearGradient><radialGradient id="dsea" cx="35%" cy="30%" r="80%"><stop offset="0" stop-color="#7fc8e0"/><stop offset="1" stop-color="#1f4f63"/></radialGradient><linearGradient id="dhl" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".55"/><stop offset=".45" stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#000" stop-opacity=".35"/></linearGradient>';
function achSvg(art,c,lk,k){var A='M9 62V27A23 23 0 0 1 55 27V62Z';return '<defs>'+ACH_DEFS+'<clipPath id="'+k+'"><path d="'+A+'"/></clipPath></defs><path d="'+A+'" fill="'+(lk?'#1c1610':'url(#dgw)')+'"/><g clip-path="url(#'+k+')"'+(lk?' style="filter:grayscale(1);opacity:.35"':'')+'>'+art+'</g>'+
 (lk?'<path d="'+A+'" fill="none" stroke="#4a3c2e" stroke-width="1.5" stroke-dasharray="3 3"/>':'<path d="'+A+'" fill="none" stroke="'+c+'" stroke-width="3.6"/><path d="'+A+'" fill="none" stroke="url(#dhl)" stroke-width="3.6"/>')}
var ACH_LEVELS=[[0,'Wee Dram','🌾'],[0.12,'Enthusiast','🥃'],[0.28,'Connoisseur','🛢️'],[0.45,'Malt Maven','🏴'],[0.62,'Master Blender','🎖️'],[0.8,'Keeper of the Quaich','👑']];
function achDefs(){if(typeof CACHE==='undefined'||!CACHE||!CACHE.length)return null;
  var C=CACHE,R=C.filter(function(e){return e.your_rating!=null}),F=C.filter(function(e){return flavorOf(e)});
  var fl=function(e,k){var f=flavorOf(e);return f&&Number(f[k])||0},ages=C.map(function(e){return parseInt(e.vintage,10)}).filter(function(a){return a>0&&a<80});
  var mr=lsGet('myrate',[]),sl=lsGet('scanlog',[]),cl=lsGet('cellog',[]);
  var days=achDays(C.map(function(e){return e.scan_date}).concat(mr.map(function(x){return x.at}),sl.map(function(x){return x.t})));
  var cr=function(e){return e.community_rating!=null&&e.community_rating!==''?Number(e.community_rating):null};
  var scot=C.filter(function(e){return /scot/i.test(e.country||'')});
  var axes=0;AX.forEach(function(k){if(F.some(function(e){return fl(e,k)>=4}))axes++});
  return [
   {id:'logged',cat:'Milestones',ic:'🥃',nm:'Dram Counter',d:'Log {n} whiskey{s}',v:C.length,t:[5,10,25,50,100,250,500]},
   {id:'full',cat:'Milestones',ic:'✍️',nm:'Full Story',d:'Write your own notes on {n} whiskey{s}',v:achCount(C,function(e){return e.your_notes&&String(e.your_notes).trim()}),t:[5,10,25,50,100]},
   {id:'photos',cat:'Milestones',ic:'📸',nm:'Shutterbug',d:'Snap or look up {n} whiskey{s} in the app',v:sl.length,t:[5,10,25,50,100]},
   {id:'countries',cat:'Exploring',ic:'🌍',nm:'Whisky Passport',d:'Try whiskeys from {n} countries',v:achUniq(C,function(e){return e.country}),t:[2,3,5,8,12]},
   {id:'scot',cat:'Exploring',ic:'🏴',nm:'Scotch Trail',d:'Try Scotch from {n} regions',v:achUniq(scot,function(e){return e.region&&e.region!==e.country?e.region:null}),t:[2,3,4,5,6]},
   {id:'styles',cat:'Exploring',ic:'🧭',nm:'Grand Tour',d:'Try {n} styles of whiskey',v:achUniq(C,function(e){return e.regional_wine_style}),t:[3,5,8,12]},
   {id:'dist',cat:'Exploring',ic:'🏭',nm:'Distillery Hopper',d:'Try {n} distilleries',v:achUniq(C,function(e){return e.distillery||e.winery}),t:[5,10,25,50,100]},
   {id:'age',cat:'Exploring',ic:'⏳',nm:'Patience',d:'Try a whiskey aged {n} years',v:ages.length?Math.max.apply(null,ages):0,t:[12,15,18,21,25,30]},
   {id:'peat',cat:'Flavor',ic:'🔥',nm:'Peat Freak',d:'Taste {n} heavily peated whiskey{s}',v:achCount(F,function(e){return fl(e,'peat')>=4}),t:[1,3,5,10,25]},
   {id:'sherry',cat:'Flavor',ic:'🍷',nm:'Sherry Bomb',d:'Taste {n} heavily sherried whiskey{s}',v:achCount(F,function(e){return fl(e,'sherry')>=4}),t:[1,3,5,10,25]},
   {id:'sea',cat:'Flavor',ic:'🌊',nm:'Sea Legs',d:'Taste {n} briny, coastal whiskey{s}',v:achCount(F,function(e){return fl(e,'maritime')>=4}),t:[1,3,5,10]},
   {id:'palette',cat:'Flavor',ic:'🎨',nm:'Full Palette',d:'Find a standout whiskey in {n} of the 9 flavors',v:axes,t:[3,6,9]},
   {id:'top',cat:'Ratings',ic:'👑',nm:'Top Shelf',d:'Rate {n} whiskey{s} 4.5 or higher',v:achCount(R,function(e){return e.your_rating>=4.5}),t:[1,3,5,10,25]},
   {id:'perfect',cat:'Ratings',ic:'💯',nm:'Perfection',d:'Give {n} whiskey{s} a perfect 5.0',v:achCount(R,function(e){return e.your_rating>=5}),t:[1,3,5]},
   {id:'tough',cat:'Ratings',ic:'🧐',nm:'Tough Crowd',d:'Rate {n} whiskey{s} at least 0.5 below the crowd',v:achCount(R,function(e){var c=cr(e);return c!=null&&c-e.your_rating>=0.5}),t:[1,5,10,25,50]},
   {id:'gem',cat:'Ratings',ic:'💎',nm:'Hidden Gem',d:'Rate {n} whiskey{s} at least 0.5 above the crowd',v:achCount(R,function(e){var c=cr(e);return c!=null&&e.your_rating-c>=0.5}),t:[1,3,5,10,25]},
   {id:'streak',cat:'Habits',ic:'⚡',nm:'On a Roll',d:'Log a whiskey {n} days in a row',v:achStreak(days),t:[2,3,5,7,14]},
   {id:'flight',cat:'Habits',ic:'🎉',nm:'Flight Night',d:'Log {n} whiskey{s} in one day',v:achMaxDay(days),t:[3,5,8]},
   {id:'weeks',cat:'Habits',ic:'📅',nm:'Regular',d:'Log whiskeys in {n} different weeks',v:achWeeks(days),t:[4,12,26,52,104]},
   {id:'serve',cat:'Habits',ic:'🧊',nm:'Mixologist',d:'Try whiskey {n} different ways (neat, rocks, cocktail…)',v:achUniq(C,function(e){return e.serve}),t:[2,3,4,5]},
   {id:'bar',cat:'Your bar',ic:'🍾',nm:'Well Stocked',d:'Keep {n} bottle{s} in your bar',v:typeof cellarCountAll==='function'?cellarCountAll():0,t:[3,6,12,24,48]},
   {id:'finish',cat:'Your bar',ic:'🫗',nm:'Last Drop',d:'Finish {n} bottle{s}',v:achCount(cl,function(x){return x.act==='drink'}),t:[1,3,5,10,25]},
   {id:'wish',cat:'Your bar',ic:'⭐',nm:'Dreamer',d:'Save {n} whiskey{s} to your wishlist',v:wl().length,t:[1,5,10,25]},
   {id:'smoke',cat:'Extras',ic:'💨',nm:'Smoke Show',d:'Run {n} smoker session{s}',v:(typeof SMOKE!=='undefined'&&SMOKE||[]).length,t:[1,5,10,25]},
   {id:'deep',cat:'Extras',ic:'🔍',nm:'Deep Diver',d:'Use Go deeper on {n} whiskey{s}',v:typeof DEEP!=='undefined'&&DEEP?Object.keys(DEEP).filter(function(k){return DEEP[k]&&!DEEP[k].loading}).length:0,t:[1,5,10,25]},
   {id:'islay',cat:'Secret',ic:'🌫️',nm:'Islay Storm',d:'Rate a heavily peated Islay 4.0 or higher',v:achCount(R,function(e){return /islay/i.test(e.region||'')&&fl(e,'peat')>=4&&e.your_rating>=4}),t:[1],secret:true}
  ]}
function showAch(){sideOpen();document.getElementById('out').innerHTML='<button class="back" onclick="sideBack()">← Back</button>'+achHtml();scrollTo(0,0)}
document.addEventListener('DOMContentLoaded',function(){['cellarLink','wishCount','applyMyRates','logScan','cxSave'].forEach(function(n){var f=window[n];if(typeof f!=='function')return;window[n]=function(){var r=f.apply(this,arguments);achSoon();return r}});
  var st=document.getElementById('st');if(st)new MutationObserver(achSoon).observe(st,{childList:true,characterData:true,subtree:true});achSoon()});
function achOpen(){showAch()}
</script></div>
<div id="dock" class="dock"><label class="btn"><span class="bmain">SNAP IT</span><small class="bsub">(a label, bottle, or whiskey list)</small><input id="z" type="file" accept="image/*" capture="environment"></label><div style="text-align:center;margin-top:8px"><label class="wlink" for="zp" style="cursor:pointer;font-size:14px">or choose a saved photo</label><input id="zp" type="file" accept="image/*" style="display:none" onchange="document.getElementById('z').onchange(event)"></div><div class="tq"><input id="tq" placeholder="Or type a whiskey, e.g. Oban 14" enterkeyhint="search" onkeydown="if(event.key===&quot;Enter&quot;)typedGo()"><button onclick="typedGo()">Ingest</button></div></div><input id="f" type="file" style="display:none"><input id="m" type="file" style="display:none">
<div class="navl navb stb"><span id="st" class="wlink" onclick="showList()">Loading your whiskey log…</span></div><div class="navl navb"><a class="wlink" onclick="showTaste()">◔ Your taste</a><a id="clink" class="wlink" onclick="showCellar()">▤ Your bar</a><a id="wlink" class="wlink" onclick="showWish()">★ Wishlist</a></div><div class="navl navb"><span id="achb" class="wlink achb" onclick="showAch()"><span>🏆 Achievements</span></span></div><div class="navl navh"><label class="wlink" for="z" style="cursor:pointer" onclick="RESTO=1">◇ At a restaurant?</label><a class="wlink" onclick="showSmoker()">≈ Smoker</a></div><div class="quip" onclick="newQuip()"><div class="qb"><div id="quipt">Nose first. Opinions later.</div><div class="qa">— The Dram Room</div></div><div class="qh">Tap for another</div></div>
<div id="out"></div>
<script>` + MATCH_JS + "\n" + SCORE_JS + String.raw`
setTimeout(function(){wishCount()},0);var CACHE=null,IDX=null,S=null,CELLAR=[],MENU=null;
(function(){try{var l=document.createElement('link');l.rel='manifest';l.href='/manifest.webmanifest';document.head.appendChild(l);var a=document.createElement('link');a.rel='apple-touch-icon';a.href='/icon-192.png';document.head.appendChild(a);var m=document.createElement('meta');m.name='theme-color';m.content='#17120d';document.head.appendChild(m);if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js')}catch(e){}})();
fetch('/cellar').then(function(r){return r.json()}).then(function(c){CELLAR0=c||[];applyCellar()}).catch(function(){});
var CELLAR0=[];
function cellKey(e){return norm(e.winery)+'|'+norm(e.wine_name)+'|'+(e.vintage||'')}
function cxGet(){return lsGet('cellx',{})}
function locSum(L){var n=0;Object.keys(L||{}).forEach(function(k){n+=L[k]});return n}
function applyCellar(){var X=cxGet(),rp={};Object.keys(X).forEach(function(k){(X[k].rep||[]).forEach(function(r){rp[r]=1})});
  CELLAR=CELLAR0.filter(function(e){return !rp[cellKey(e)]}).concat(Object.keys(X).map(function(k){var o=X[k],n=locSum(o.locs);return n>0?Object.assign({},o.entry,{cellar_count:n,locs:o.locs,_ck:k}):null}).filter(Boolean));cellarLink()}
function locName(l){return l||'Cellar'}
function locClean(v){v=String(v||'').trim();return /^cellar$/i.test(v)?'':v}
function allLocs(){var X=cxGet(),m={'':1};Object.keys(X).forEach(function(k){Object.keys(X[k].locs||{}).forEach(function(l){m[l]=1})});return Object.keys(m)}
var CLOCS=[],CMOVE=-1,CADD=1;
function celForm(id){var c=cxFor(id),L=c.o.locs;CLOCS=Object.keys(L).filter(function(l){return L[l]>0});
  var h='';CLOCS.forEach(function(l,i){h+='<div class="clr"><span class="clrn"><b>'+esc(locName(l))+'</b> ×'+L[l]+'</span><button class="mini" onclick="celDrink('+i+')">🍷 Drank one</button></div>';
    if(CMOVE===i)h+='<div class="clm">Move <select id="cmq">'+Array.apply(null,{length:L[l]}).map(function(_,j){return '<option>'+(j+1)+'</option>'}).join('')+'</select> to'+locPick('cmto',l)+'<button class="fxgo" onclick="celMove('+i+')">Move</button></div>'});
  if(!CLOCS.length)h+='<div class="su" style="margin-bottom:8px">Not on your bar yet.</div>';
  if(c.o.srcs&&c.o.srcs.length)h+='<div class="pn" style="margin-top:8px">Received from: '+c.o.srcs.map(esc).join(', ')+'</div>';
  h+='<div class="clm"><b>Add bottles</b><div class="cstep"><button class="mini" onclick="celStep(-1)">−</button><span id="cadn">'+CADD+'</span><button class="mini" onclick="celStep(1)">+</button></div>Received from'+srcPick()+'<button class="fxgo" onclick="celAdd()">Add to bar</button></div>';
  return h+'<div class="pn" style="margin-top:8px">Saved to your bar.</div>'}
function locPick(idn,cur){var L=allLocs();return '<input id="'+idn+'" class="cloc" placeholder="Location, e.g. Liquor cabinet" value="'+esc(cur===''?'':cur||'')+'"><div class="chips" style="margin:6px 0 8px">'+L.map(function(l){return '<button class="chip" onclick="document.getElementById(&quot;'+idn+'&quot;).value=this.dataset.l" data-l="'+esc(l)+'">'+esc(locName(l))+'</button>'}).join('')+'</div>'}
function toggleCel(){var f=document.getElementById('celf');if(f)f.style.display=f.style.display==='none'?'block':'none'}
function celRe(open){render();var f=document.getElementById('celf');if(f&&open){f.style.display='block'}}
function celStep(d){CADD=Math.max(1,Math.min(24,CADD+d));var e=document.getElementById('cadn');if(e)e.textContent=CADD}
function srcPick(){var X=cxGet(),m={};Object.keys(X).forEach(function(k){(X[k].srcs||[]).forEach(function(v){m[v]=1})});var L=Object.keys(m);return '<input id="csrc" class="cloc" placeholder="e.g. Costco, gift from Dana, winery visit">'+(L.length?'<div class="chips" style="margin:6px 0 8px">'+L.map(function(v){return '<button class="chip" onclick="document.getElementById(&quot;csrc&quot;).value=this.dataset.v" data-v="'+esc(v)+'">'+esc(v)+'</button>'}).join('')+'</div>':'<div style="height:8px"></div>')}
function celAdd(){var id=identity(),c=cxFor(id),to='',src=(document.getElementById('csrc').value||'').trim();c.o.locs[to]=(c.o.locs[to]||0)+CADD;if(src){c.o.srcs=c.o.srcs||[];if(c.o.srcs.indexOf(src)<0)c.o.srcs.push(src)}cxSave(c,'add',CADD,null,to,src);CADD=1;CMOVE=-1;celRe(true)}
function celDrink(i){var id=identity(),c=cxFor(id),l=CLOCS[i];if(!c.o.locs[l])return;c.o.locs[l]-=1;if(!c.o.locs[l])delete c.o.locs[l];cxSave(c,'drink',1,l,null);CMOVE=-1;render();var f=document.getElementById('ratef');if(f){f.style.display='block';f.scrollIntoView({behavior:'smooth',block:'center'})}}
function celMoveOpen(i){CMOVE=CMOVE===i?-1:i;celRe(true)}
function celMove(i){var id=identity(),c=cxFor(id),l=CLOCS[i],q=Number(document.getElementById('cmq').value)||1,to=locClean(document.getElementById('cmto').value);if(to===l){CMOVE=-1;celRe(true);return}
  q=Math.min(q,c.o.locs[l]||0);if(!q)return;c.o.locs[l]-=q;if(!c.o.locs[l])delete c.o.locs[l];c.o.locs[to]=(c.o.locs[to]||0)+q;cxSave(c,'move',q,l,to);CMOVE=-1;celRe(true)}
function cellarCount(id){var k=norm(id.winery)+'|'+norm(id.wine_name),n=0;CELLAR.forEach(function(e){if(norm(e.winery)+'|'+norm(e.wine_name)===k&&(!id.vintage||!e.vintage||Number(e.vintage)===Number(id.vintage)))n+=Number(e.cellar_count||1)});return n}
async function shrink(file,max,q){var img=await new Promise(function(r){var i=new Image();i.onload=function(){r(i)};i.src=URL.createObjectURL(file)});
  var s=Math.min(1,max/Math.max(img.width,img.height)),c=document.createElement('canvas');c.width=img.width*s;c.height=img.height*s;c.getContext('2d').drawImage(img,0,0,c.width,c.height);return c.toDataURL('image/jpeg',q)}
function callMenu(data,m){return fetch('/menu',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({image:data,model:m})}).then(function(r){return r.json()}).catch(function(e){return {model:m,error:String(e)}})}
document.getElementById('m').onchange=async function(e){var file=e.target.files[0];if(!file)return;e.target.value='';var out=document.getElementById('out'),adding=MENU&&MENU.adding;
  var data=await shrink(file,1600,0.85);out.innerHTML='<img class="thumb" src="'+data+'"><div class="card"><div class="muted">Reading the whiskey list\u2026 (longer lists take ~10s)</div></div>';
  var t0=performance.now(),x=await callMenu(data,'gemma');if(x.error||!x.items||!x.items.length)x=await callMenu(data,'scout');
  if(x.error||!x.items||!x.items.length){out.innerHTML='<img class="thumb" src="'+data+'"><div class="card">Couldn\'t read that list. Try a flatter, closer shot of one page.<div class="muted">'+esc(x.error||x.raw||'no whiskeys found')+'</div></div>';if(adding)MENU.adding=false;return}
  while(!IDX)await new Promise(function(r){setTimeout(r,100)});
  var items=x.items.map(function(r){return menuItem(r,data)});logScans(x.items);
  if(adding){MENU.items=MENU.items.concat(items);MENU.pages++;MENU.adding=false}else MENU={items:items,pages:1};
  MENU.ms=Math.round(performance.now()-t0);MENU.model=x.model;renderMenu()};
function snapHedge(data){return new Promise(function(res){var done=false,started=1,finished=0,last=null,t;
  function ok(x){return x&&!x.error&&x.items&&x.items.length}
  function fin(x){finished++;if(done)return;if(ok(x)){done=true;clearTimeout(t);res(x);return}last=x;if(started===1){clearTimeout(t);go()}else if(finished>=started)res(last)}
  function go(){if(started>1)return;started=2;callSnap(data,'scout').then(fin)}
  callSnap(data,'gemma').then(fin);t=setTimeout(go,6000)})}
function callSnap(data,m){var ac=new AbortController(),tm=setTimeout(function(){ac.abort()},20000);return fetch('/snap',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({image:data,model:m}),signal:ac.signal}).finally(function(){clearTimeout(tm)}).then(function(r){return r.json()}).catch(function(e){return {model:m,error:String(e)}})}
document.getElementById('z').onchange=async function(e){PREV=null;TP=null;var file=e.target.files[0];if(!file)return;e.target.value='';var out=document.getElementById('out'),adding=MENU&&MENU.adding;
  var data=await shrink(file,1280,0.85);out.innerHTML='<img class="thumb" src="'+data+'"><div class="card"><div class="muted">Reading\u2026</div></div>';
  var t0=performance.now(),x=await snapHedge(data);
  if(x.error||!x.items||!x.items.length){out.innerHTML='<img class="thumb" src="'+data+'"><div class="card">Couldn\'t read that. Try a straight-on, closer shot.<div class="muted">'+esc(x.error||x.raw||'nothing found')+'</div></div>';if(adding)MENU.adding=false;return}
  while(!IDX)await new Promise(function(r){setTimeout(r,100)});
  var ms=Math.round(performance.now()-t0);
  if(!adding&&x.kind==='label'&&x.items.length===1){var r=x.items[0],read={winery:r.producer||'',wine_name:r.wine||'',vintage:r.vintage||null,region:r.region||'',grape:r.grape||'',other_text:r.other_text||''};
    var m2=matchLabel(read,IDX),v=verdict(m2);
    S={data:data,read:read,matches:m2,verdict:v,pick:(!m2.length||v==='new'||m2[0].score<0.7||(read.wine_name&&m2[0].name_score<0.45))?-1:0,vintage:read.vintage?Number(read.vintage):null,ms:ms,model:x.model,note:'',snapItems:x.items};render();logScan();return}
  S=null;var items=x.items.map(function(r){return menuItem(r,data)});logScans(x.items);
  if(adding){MENU.items=MENU.items.concat(items);MENU.pages++;MENU.adding=false}else MENU={items:items,pages:1,kind:x.kind};
  MENU.ms=ms;MENU.model=x.model;renderMenu()};
async function typedGo(){var el=document.getElementById('tq'),q=(el.value||'').trim();if(!q)return;el.blur();PREV=null;TP=null;MENU=null;
  var out=document.getElementById('out');out.innerHTML='<div class="card"><div class="muted">Looking up “'+esc(q)+'”…</div></div>';
  var ym=q.match(/\b(19[5-9]\d|20[0-4]\d)\b/),y=ym?Number(ym[1]):null,t=q.replace(/\b(19[5-9]\d|20[0-4]\d)\b/,' ').replace(/\s+/g,' ').trim();
  var it=null;try{var ac=new AbortController(),tm=setTimeout(function(){ac.abort()},12000);var j=await fetch('/parse',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({text:q}),signal:ac.signal}).then(function(r){return r.json()});clearTimeout(tm);it=j&&j.item}catch(e){}
  while(!IDX)await new Promise(function(r){setTimeout(r,100)});
  var vy=it&&Number(it.vintage)>0&&Number(it.vintage)<100?Number(it.vintage):y;
  var read=it&&(it.producer||it.wine)?{winery:String(it.producer||''),wine_name:String(it.wine||''),vintage:vy,region:String(it.region||''),grape:String(it.grape||''),other_text:t}:{winery:'',wine_name:t,vintage:y,region:'',grape:'',other_text:t};
  var m2=matchLabel(read,IDX),v=verdict(m2);
  S={data:null,read:read,matches:m2,verdict:v,pick:(!m2.length||v==='new'||m2[0].score<0.7||(read.wine_name&&m2[0].name_score<0.45))?-1:0,vintage:vy,ms:0,model:'typed',note:'',typed:q};render();logScan();el.value=''}
function logScan(){try{var id=identity(),L=lsGet('scanlog',[]);L.push({t:Date.now(),winery:id.winery,wine_name:id.wine_name,vintage:id.vintage||null,typed:S&&S.typed||null});if(L.length>500)L=L.slice(-500);lsSet('scanlog',L)}catch(e){}}
function fmtD(t){return new Date(t).toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'})}
function menuItem(r,data){var read={winery:r.producer||'',wine_name:r.wine||'',vintage:r.vintage?Number(r.vintage):null,region:r.region||'',grape:r.grape||''};
  var ms=matchLabel(read,IDX),v=verdict(ms);
  var st={data:data,read:read,matches:ms,verdict:v,pick:(!ms.length||v==='new'||ms[0].score<0.7||(read.wine_name&&ms[0].name_score<0.45))?-1:0,vintage:read.vintage,ms:0,model:'',note:'',fromMenu:true,price:r.price_bottle||r.price_glass||null};
  var id=identityOf(st),p=predict(id,CACHE);
  return {st:st,id:id,p:p,glass:r.price_glass!=null?Number(r.price_glass):null,bottle:r.price_bottle!=null?Number(r.price_bottle):null,section:r.section||''}}
function miniRing(s){var off=(163*(1-Math.max(0,Math.min(1,s/5)))).toFixed(1);return '<div class="mr"><svg width="64" height="64" viewBox="0 0 64 64"><circle cx="32" cy="32" r="26" fill="none" stroke="#3a2d20" stroke-width="6"/><circle cx="32" cy="32" r="26" fill="none" stroke="'+scoreColor(s)+'" stroke-width="6" stroke-linecap="round" stroke-dasharray="163" stroke-dashoffset="'+off+'"/></svg><div class="v">'+s.toFixed(1)+'</div></div>'}
// ---- Edit details (region, country, style...; saved to every row of this bottle) ----
var EDIT_FIELDS=[['distillery','Distillery'],['abv','ABV % (or proof)','num'],['regional_wine_style','Style'],['country','Country'],['region','Region'],['cask','Cask']];

function fldKeys(id){var b=norm(id.winery)+'|'+norm(id.wine_name),k=wlKey(id),L=[];(CACHE||[]).forEach(function(z){if(z._local)return;var zk=z.wkey||wlKey(z);if(norm(z.winery)+'|'+norm(z.wine_name)===b&&L.indexOf(zk)<0)L.push(zk)});L.sort(function(a,c){return (c===k)-(a===k)});return L}
function fldRow(id){var k=fldKeys(id)[0];return k&&rowFor(k)||{}}
function fldForm(id){var e=fldRow(id);return '<div class="fxh">Fix a detail. It updates every entry of this one in your list.</div>'+EDIT_FIELDS.map(function(f){return '<label>'+f[1]+'<input id="fd_'+f[0]+'" value="'+esc(e[f[0]]==null?'':String(e[f[0]]))+'"'+(f[2]==='num'?' inputmode="decimal"':'')+'></label>'}).join('')+'<button class="fxgo" onclick="saveFld()">Save details</button>'}
function toggleFld(){var el=document.getElementById('fldf');if(el)el.style.display=el.style.display==='none'?'block':'none'}
function saveFld(){var id=identity(),K=fldKeys(id),k=K[0],e=fldRow(id),jobs=[];EDIT_FIELDS.forEach(function(f){var el=document.getElementById('fd_'+f[0]);if(!el)return;var v=el.value.trim(),cur=e[f[0]]==null?'':String(e[f[0]]);if(v===cur)return;
    if(f[2]==='num'){var m=v.match(/[\d.]+/);v=m?Number(m[0]):'';if(/proof/i.test(el.value)&&v)v=Math.round(v*5)/10}
    (CACHE||[]).forEach(function(z){if(K.indexOf(z.wkey||wlKey(z))>=0){z[f[0]]=v===''?null:v;z._fl=undefined;z._rp=undefined}});
    jobs.push(api('field',{k:k,rep:K.slice(1),field:f[0],value:v}))});
  if(!jobs.length){toggleFld();return}
  Promise.all(jobs).then(function(r){var bad=r.filter(function(x){return !x||!x.ok}).length;if(bad)alert('Some details couldn\u2019t be saved. Try again.');S.p2=null;render()})}
// ---- Dish fit: rank a scanned list for what you're eating ----
function dishGo(){var el=document.getElementById('dishq'),d=(el&&el.value||'').trim();if(!d||!MENU)return;MENU.dish=d;MENU.dishBusy=true;renderMenu();
  var items=MENU.items.map(function(x){return {label:[x.id.winery,x.id.wine_name,x.id.vintage].filter(Boolean).join(' '),style:x.id.style||x.p.variety||x.st.read.grape||''}});
  fetch('/api/dish',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({dish:d,items:items})}).then(function(r){return r.json()}).then(function(j){var F=j&&j.fits||[];
    MENU.items.forEach(function(x,i){x.fit=F[i]&&F[i].fit?F[i]:null});MENU.dishBusy=false;renderMenu()}).catch(function(){MENU.dishBusy=false;MENU.dishErr=true;renderMenu()})}
function dishClear(){if(!MENU)return;MENU.dish=null;MENU.items.forEach(function(x){x.fit=null});renderMenu()}

function renderMenu(){var rk=function(x){return x.fit&&MENU.dish?0.6*x.p.score+0.4*x.fit.fit:x.p.score},it=MENU.items.slice().sort(function(a,b){return rk(b)-rk(a)});MENU.sorted=it;
  var priced=it.filter(function(x){return x.bottle}).map(function(x){return x.bottle}).sort(function(a,b){return a-b}),med=priced.length?priced[Math.floor((priced.length-1)/2)]:null,best=null;
  if(med!=null)it.forEach(function(x){if(x.bottle&&x.bottle<=med&&x.p.score>=3.5&&(!best||x.p.score>best.p.score))best=x});
  var h='<div class="muted" style="margin-top:12px">'+it.length+' whiskeys \u00b7 '+MENU.pages+' photo'+(MENU.pages>1?'s':'')+' \u00b7 '+MENU.model+' '+MENU.ms+' ms \u00b7 ranked by your predicted score'+(MENU.dish&&!MENU.dishBusy?' and fit with '+esc(MENU.dish):'')+'</div>';
  h+='<div class="tq dishq"><input id="dishq" placeholder="What are you eating? e.g. ribeye" value="'+esc(MENU.dish||'')+'" onkeydown="if(event.key===\'Enter\')dishGo()"><button onclick="dishGo()">'+(MENU.dishBusy?'\u2026':'Match')+'</button>'+(MENU.dish?'<button onclick="dishClear()">\u2715</button>':'')+'</div>'+(MENU.dishErr?'<div class="muted">Couldn\u2019t check the dish. Try again.</div>':'');
  h+='<div class="grid">'+it.map(function(x,i){var b='';if(x.p.tier===1)b+='<span class="br">Rated '+x.p.score.toFixed(1)+'</span>';var cc=cellarCount(x.id);if(cc)b+='<span class="bc">On bar ('+cc+')</span>';if(x===best)b+='<span class="bv1">Best value</span>';if(x.st.verdict==='pick'&&x.st.pick>=0)b+='<span>Check match</span>';if(x.fit&&MENU.dish)b+='<span class="bf" title="'+esc(x.fit.why)+'" style="color:'+occColor(x.fit.fit)+'">Dish fit '+x.fit.fit+'/5</span>';
    var price=x.bottle?'$'+x.bottle:(x.glass?'$'+x.glass+' gl':'');
    return '<div class="mc" onclick="openItem('+i+')"><span class="rk">#'+(i+1)+'</span><span class="pr">'+price+'</span>'+miniRing(x.p.score)+'<div class="mcf" style="color:'+(x.p.tier===1?'#d9c7a7':CONF_COLOR[x.p.confidence])+'">'+(x.p.tier===1?'previous':x.p.confidence)+'</div><div class="mn">'+esc(x.id.wine_name)+'</div><div class="mm">'+esc([x.id.winery,x.id.vintage?x.id.vintage+' yr':''].filter(Boolean).join(' \u00b7 '))+'</div>'+(b?'<div class="bd">'+b+'</div>':'')+(x.fit&&MENU.dish&&x.fit.why?'<div class="fw">'+esc(x.fit.why)+'</div>':'')+'</div>'}).join('')+'</div>';
  h+='<div style="margin-top:14px"><label class="btn b2" onclick="MENU.adding=true">+ Add another photo<input type="file" accept="image/*" capture="environment" onchange="document.getElementById(\'z\').onchange(event)"></label></div>';
  document.getElementById('out').innerHTML=h;window.scrollTo(0,0);menuProf()}
function openItem(i){var x=MENU.sorted[i];S=x.st;S.p2=null;render();window.scrollTo(0,0)}
function backToMenu(){S=null;renderMenu()}
// ---- Scanned: every wine read off a wine list, menu or shelf photo lands in your whiskey log (2026-12-10) ----
function scDay(){var d=new Date();return d.getFullYear()+'-'+('0'+(d.getMonth()+1)).slice(-2)+'-'+('0'+d.getDate()).slice(-2)}
function scVin(r){var v=Number(r&&r.vintage);return v>0?v:''}
function scKey(r){return norm(r.producer||'')+'|'+norm(r.wine||'')+'|'+scVin(r)}
function scans(){return lsGet('scans',[])}
function scToast(t){var e=document.createElement('div');e.textContent=t;e.style.cssText='position:fixed;left:50%;bottom:28px;transform:translateX(-50%);background:#e8dcc8;color:#17120d;padding:10px 16px;border-radius:12px;font-weight:600;font-size:14px;z-index:95;max-width:90%;text-align:center;box-shadow:0 8px 24px rgba(0,0,0,.5)';document.body.appendChild(e);setTimeout(function(){e.remove()},2600)}
function scOnList(r){if(!IDX||!r)return false;var ms=matchLabel({winery:r.producer||'',wine_name:r.wine||'',vintage:scVin(r)||null,region:r.region||'',grape:r.grape||''},IDX);return verdict(ms)==='confident'}
function scRows(){return scans().filter(function(s){return !scOnList(s.item)})}
function logScans(raw){var day=scDay(),L=scans(),seen={},out=[],nw=0;
  (raw||[]).forEach(function(r){if(!r||!(r.producer||r.wine))return;var k=scKey(r);if(seen[k])return;seen[k]=1;out.push(r);
    var s=L.filter(function(x){return x.k===k})[0];
    if(s){if(s.last_seen!==day){s.times=(s.times||1)+1;s.last_seen=day}s.item=r;if(r.price_glass!=null)s.price_glass=r.price_glass;if(r.price_bottle!=null)s.price_bottle=r.price_bottle}
    else{L.unshift({k:k,item:r,price_glass:r.price_glass==null?null:r.price_glass,price_bottle:r.price_bottle==null?null:r.price_bottle,first_seen:day,last_seen:day,times:1});if(!scOnList(r))nw++}});
  if(!out.length)return;lsSet('scans',L);var q=lsGet('scanq',[]);q.push({items:out,day:day});lsSet('scanq',q);flushScans();if(nw)scToast('Added '+nw+' to your whiskey log under Scanned')}
var SCBUSY=false;
function flushScans(){var q=lsGet('scanq',[]);if(!q.length||SCBUSY)return Promise.resolve();SCBUSY=true;
  return q.reduce(function(pr,b){return pr.then(function(){return fetch('/api/scans',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)}).then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(j){if(!j||!j.ok)throw 0;var c=lsGet('scanq',[]);c.shift();lsSet('scanq',c)})})},Promise.resolve()).catch(function(){}).then(function(){SCBUSY=false})}
function pullScans(){flushScans().then(function(){return fetch('/api/scans',{cache:'no-store'}).then(function(r){return r.json()})}).then(function(j){if(j&&j.list&&!lsGet('scanq',[]).length){lsSet('scans',j.list);if(WL&&document.getElementById('wltab'))renderList()}}).catch(function(){})}
var SCV=[];
function scShort(d){var t=new Date(String(d)+'T12:00:00');return isNaN(t)?'':t.toLocaleDateString('en-US',{month:'short',day:'numeric'})}
function wlTab(f){WL.f=f;WL.y=0;renderList();scrollTo(0,0)}
function wlTabs(){var el=document.getElementById('wltab');if(!el)return;el.innerHTML=[['','All whiskeys'],['scan','Scanned ('+scRows().length+')']].map(function(o){var on=(WL.f||'')===o[0];return '<button onclick="wlTab(\''+o[0]+'\')" style="background:'+(on?'#2f261a':'#221a12')+';border:1px solid '+(on?'#d98e2b':'#3a2d20')+';color:'+(on?'#f0c987':'#e8dcc8')+';border-radius:999px;padding:6px 12px;font-size:13px;cursor:pointer">'+o[1]+'</button>'}).join('')}
function renderScans(){var qs=norm(WL.q||'').split(' ').filter(Boolean),all=scRows();
  var L=all.map(function(s){var r=s.item||{},m=menuItem(r,'');return {s:s,r:r,m:m,t:norm([r.producer,r.wine,r.region,r.grape,r.vintage].join(' '))}}).filter(function(x){return qs.every(function(q){return x.t.indexOf(q)>=0})});
  var nmOf=function(id){return norm(id.wine_name).indexOf(norm(id.winery))===0?id.wine_name:id.winery+' '+id.wine_name};
  var sk=WL.s==='a'?'y':['r','n','y'].indexOf(WL.s)<0?'r':WL.s;
  L=srtBy(L,sk==='n'?function(x){return norm(nmOf(x.m.id))}:sk==='y'?function(x){return String(x.s.last_seen||'')}:function(x){return x.m.p.score},(sk==='n')!==!!WL.d);SCV=L;
  var so=document.getElementById('wlso');if(so)so.innerHTML='<span class="muted">'+L.length+' scanned, not in your log yet · Sort:</span> '+sortLinks([['r','Predicted'],['n','A–Z','Z–A'],['y','Recently seen']],sk,!!WL.d);
  var h='';L.forEach(function(x,i){var s=x.s,id=x.m.id,t=s.times||1,pr=s.price_bottle?'$'+s.price_bottle:s.price_glass?'$'+s.price_glass+' glass':'';
    h+='<div style="display:flex;align-items:flex-start;gap:2px"><button class="cli" style="flex:1" onclick="openScanWine('+i+')"><span class="clt"><b>'+esc(nmOf(id))+'</b><span class="muted" style="display:block">'+esc([id.region,id.vintage].filter(Boolean).join(' · '))+'</span><span class="muted" style="display:block">'+esc(['Seen '+scShort(s.last_seen)+(t>1?' · '+t+' times':''),pr].filter(Boolean).join(' · '))+'</span></span><span class="wls" style="color:'+scoreColor(x.m.p.score)+'">'+x.m.p.score.toFixed(1)+'</span></button><button onclick="scanRm('+i+')" aria-label="Remove" style="background:none;border:0;color:#6b5f4f;font-size:17px;padding:14px 2px 14px 6px;cursor:pointer">✕</button></div>'});
  var el=document.getElementById('wlr');if(el)el.innerHTML=h||'<div class="su">'+(all.length?'No scanned whiskeys match.':'Nothing yet. Snap a whiskey list, menu or shelf and every bottle on it lands here, so you can find it again.')+'</div>'}
function openScanWine(i){var x=SCV[i];if(!x)return;if(WL)WL.y=scrollY;var m=menuItem(x.r,'');S=m.st;S.fromMenu=false;S.fromList=true;S.p2=null;render();scrollTo(0,0)}
function scanRm(i){var x=SCV[i];if(!x)return;lsSet('scans',scans().filter(function(s){return s.k!==x.s.k}));var q=lsGet('scanq',[]);q.push({action:'remove',k:x.s.k});lsSet('scanq',q);flushScans();renderList()}
fetch('/cache').then(function(r){return r.json()}).then(function(c){CACHE=c;applyMyRates();document.getElementById('st').textContent=IDX.list.length+' whiskeys in your log';syncAll();syncWish();pullCrit();pullPhotos();pullScans()});
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function safeUrl(u){u=String(u==null?'':u).trim();return /^https?:\/\//i.test(u)?u:'#'}
function race(data){return new Promise(function(res){var done=false,fails=[],n=1,slow=false;
  function fin(x){if(done)return;if(x&&!x.error&&x.read){done=true;x.note=(slow&&x.model==='scout'&&!fails.length?'gemma slow (>3s)':fails.join(' | '));res(x);return}
    fails.push(x.model+' failed: '+String(x.error||('no JSON: '+(x.raw||''))).slice(0,120));if(n===1)go();else if(fails.length===2){done=true;res({error:fails.join(' | ')})}}
  function go(){if(n===2)return;n=2;call(data,'scout').then(function(x){x.model='scout';fin(x)})}
  call(data,'gemma').then(function(x){x.model='gemma';fin(x)});
  setTimeout(function(){if(!done&&n===1){slow=true;go()}},3000)})}
function call(data,m){return fetch('/read',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({image:data,model:m})}).then(function(r){return r.json()}).catch(function(e){return {model:m,error:String(e)}})}
document.getElementById('f').onchange=async function(e){var file=e.target.files[0];if(!file)return;var out=document.getElementById('out');
  var img=await new Promise(function(r){var i=new Image();i.onload=function(){r(i)};i.src=URL.createObjectURL(file)});
  var s=Math.min(1,1024/Math.max(img.width,img.height)),c=document.createElement('canvas');c.width=img.width*s;c.height=img.height*s;c.getContext('2d').drawImage(img,0,0,c.width,c.height);
  var data=c.toDataURL('image/jpeg',0.85);out.innerHTML='<img class="thumb" src="'+data+'"><div class="card"><div class="muted">Reading label…</div></div>';
  var t0=performance.now(),x=await race(data);
  if(x.error||!x.read){out.innerHTML='<img class="thumb" src="'+data+'"><div class="card">Couldn\'t read that label. Try a straight-on, closer shot.<div class="muted">'+esc(x.error||x.raw)+'</div></div>';return}
  while(!IDX)await new Promise(function(r){setTimeout(r,100)});
  var ms=matchLabel(x.read,IDX),v=verdict(ms);
  S={data:data,read:x.read,matches:ms,verdict:v,pick:(v==='new'||ms[0].score<0.7||(x.read.wine_name&&ms[0].name_score<0.45))?-1:0,vintage:x.read.vintage?Number(x.read.vintage):null,ms:Math.round(performance.now()-t0),model:x.model,note:x.note||''};
  render();};
function identity(){return identityOf(S)}
function identityOf(S){var r=S.read;if(S.pick<0)return {winery:r.winery||'Unknown producer',wine_name:r.wine_name||r.grape||'Unknown whiskey',vintage:S.vintage,region:r.region||'',style:'',grapeHint:r.grape,country:''};
  var m=S.matches[S.pick],e=CACHE.find(function(z){return norm(z.winery)+'|'+norm(z.wine_name)===m.key});
  return {winery:e.winery,wine_name:e.wine_name,vintage:S.vintage,region:e.region||r.region||'',style:e.regional_wine_style||'',grapeHint:r.grape,country:e.country||'',onFile:m.vintages_on_file}}
function render(){var id=identity(),p=predict(id,CACHE),col=scoreColor(p.score),off=(377*(1-Math.max(0,Math.min(1,p.score/5)))).toFixed(1);
  var h=(S.fromMenu?'<button class="back" onclick="backToMenu()">\u2190 Back to the list</button>':S.fromList?'<button class="back" onclick="backList()">← Back to your whiskey log</button>':S.fromCellar?'<button class="back" onclick="backCellar()">\u2190 Back to your bar</button>':'')+(S.data?'<img class="thumb" src="'+S.data+'">':listImg(id)?'<img class="thumb lim'+(LIMO?' limo':'')+'" src="'+listImg(id)+'" onerror="this.remove()">':'');
  h+='<div class="card"><div class="ring-wrap"><svg width="140" height="140" viewBox="0 0 140 140"><circle class="ring-bg" cx="70" cy="70" r="60"/><circle class="ring-fg" cx="70" cy="70" r="60" stroke="'+col+'" stroke-dasharray="377" stroke-dashoffset="'+off+'"/></svg><div class="ring-label"><div class="score">'+p.score.toFixed(1)+'</div></div></div>';
  var cc=cellarCount(id);if(cc)h+='<div class="cel">On your bar ('+cc+')</div>';
  h+=(p.tier===1?'<div class="confidence" style="color:#d9c7a7">Previous score</div>':'<div class="confidence" style="color:'+CONF_COLOR[p.confidence]+'">'+p.confidence+' confidence</div>')+'<div class="wine-name">'+esc(id.wine_name)+'</div>';
  h+='<div class="wine-meta">'+esc([id.winery,id.vintage?id.vintage+' yr':'No age statement',id.region].filter(Boolean).join(' · '))+'</div>';
  if(p.parts){h+='<button class="link" onclick="this.nextSibling.classList.toggle(\'open\')">Why this score?</button><div class="why">'+p.parts.map(function(q){return '<div><span>'+esc(q.label)+' <span class="muted">· '+esc(q.src)+'</span></span><span>'+q.value.toFixed(2)+' × '+q.weight+'</span></div>'}).join('')+(p.trend?'<div><span>Vintage trend</span><span>'+(p.trend>0?'+':'')+p.trend+'</span></div>':'')+(p.vadj?'<div><span>Vintage <span class="muted">· '+esc(p.vadj.note)+'</span></span><span>'+(p.vadj.adj>0?'+':'')+p.vadj.adj+'</span></div>':'')+'</div>'}
  h+='<button class="link" onclick="tg(this)">Other predicted scores</button><div class="why ops" id="opsb">'+opsHtml(id,p)+'</div>';
  var vs=[];(id.onFile||[]).forEach(function(z){var y=Number(z.vintage);if(y&&vs.indexOf(y)<0)vs.push(y)});vs.sort(function(a,b){return b-a});
  var opts=vs.filter(function(y){return y!==S.vintage});
  var _yr='';if(!S.vintage||opts.length){_yr+='<div class="chips"><span class="muted" style="width:100%">'+(S.vintage?'Other ages of this whiskey in your log:':'No age on the label. Pick one?')+'</span>';
    opts.forEach(function(y){_yr+='<button class="chip" onclick="setV('+y+')">'+y+'</button>'});_yr+='</div>'}
  var _hf='<div class="hr"></div><button class="fix" onclick="toggleFix()">\u270e Wrong bottle or age?</button><div class="fixf" id="fixf" style="display:none">'+fixForm()+'</div>'+(fldKeys(id).length?'<button class="fix" onclick="toggleFld()">\u270e Edit details</button><div class="fixf" id="fldf" style="display:none">'+fldForm(id)+'</div>':'');
  h+='<div class="acts"><button class="act" onclick="toggleCel()">▤ Bar</button><button class="act" onclick="toggleRate()">'+(myRate(id)?'✓ Rated '+myRate(id).rating.toFixed(1)+(myRate(id).at?' · '+new Date(myRate(id).at).toLocaleDateString('en-US',{month:'short',day:'numeric'}):''):'✓ Rate it')+'</button><button class="act" id="wbtn" onclick="toggleWish()">'+(inWish(id)?'★ Wishlist':'☆ Wishlist')+'</button><button class="act" onclick="shareCard()">↗ Share card</button><button class="act" onclick="goDeep()">🔎 Go deeper</button></div>'+deepBox(id)+'<div class="fixf ratef" id="ratef" style="display:none">'+rateForm(id,p)+'</div><div class="fixf celf" id="celf" style="display:none">'+celForm(id)+'</div>'+_yr+_hf;
  h+='</div>';
  if(!S.userPicked&&(S.verdict!=='confident'||S.pick!==0)){h+='<div class="muted">'+(S.verdict==='new'?'Not in your log? Or tap a match:':'Not sure which whiskey. Tap the right one:')+'</div><div class="alt">';
    S.matches.forEach(function(m,i){h+='<button class="'+(i===S.pick?'on':'')+'" onclick="setP('+i+')"><span>'+esc(m.winery)+' — '+esc(m.wine_name)+'</span><span class="s">'+m.score+'</span></button>'});
    h+='<button class="'+(S.pick<0?'on':'')+'" onclick="setP(-1)"><span>None of these (new whiskey)</span><span></span></button></div>'}
  h+='<div class="card fc" id="full">'+fullCard(id,p)+'</div>';
  h+='<div class="dbg"><b>Testing info</b> (for testing only, won'+"'"+'t be in the final app)<br>'+(S.fromMenu?'from whiskey list':S.model+' \u00b7 '+S.ms+' ms')+(S.note?' · '+esc(S.note):'')+' · read: '+esc([S.raw0?S.raw0.winery:S.read.winery,S.raw0?S.raw0.wine_name:S.read.wine_name,S.raw0?S.raw0.vintage:S.read.vintage].filter(Boolean).join(' · '))+(S.raw0?' (you corrected it)':'')+'</div>';
  document.getElementById('out').innerHTML=h;pass2(id,p)}
// ---- Other predicted scores (Vivino fit and typical misses from leave-one-out on 768 of your rated wines, 2026-11-28) ----
var VIVA=1.16,VIVB=0.541;
function tg(b){b.nextSibling.classList.toggle('open')}
function lsGet(k,d){try{return JSON.parse(localStorage.getItem(k)||'null')||d}catch(e){return d}}
function lsSet(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function logCrit(key,avg){var L=lsGet('critlog',{});L[key]=avg;lsSet('critlog',L)}
function critCal(){var L=lsGet('critlog',{}),pts=[];
  Object.keys(L).forEach(function(k){var q=k.split('|'),e=CACHE.find(function(z){return norm(z.winery)===q[0]&&norm(z.wine_name)===q[1]&&String(z.vintage)===q[2]&&z.your_rating!=null});if(e)pts.push([L[k],e.your_rating])});
  if(pts.length<10)return {n:pts.length};
  var n=pts.length,mx=0,my=0,sxy=0,sxx=0;pts.forEach(function(q){mx+=q[0];my+=q[1]});mx/=n;my/=n;
  pts.forEach(function(q){sxy+=(q[0]-mx)*(q[1]-my);sxx+=(q[0]-mx)*(q[0]-mx)});var b=sxx?sxy/sxx:0;return {n:n,a:my-b*mx,b:b}}
function clamp5(x){return Math.min(5,Math.max(1,x))}
function otherScores(id,p,P){var tier1=p.tier===1,q=p;
  if(tier1){var t0=p.t||idFull(id,CACHE);q=predict(id,CACHE.filter(function(z){return !sameBottleW(t0,z)}))}
  var cv=P.comm&&P.comm.found?P.comm.rating:(P.savedComm||null),cal=critCal(),ca=null;if(P.crit&&P.crit.avg&&cal.b!=null)ca=clamp5(cal.a+cal.b*P.crit.avg);
  return {tier1:tier1,actual:tier1?p.score:null,form:q.score,hist:q.base!=null?Math.min(q.base,4.7):null,flav:q.flavorScore!=null?Math.max(1,Math.min(5,q.flavorScore)):null,comm:cv,ca:ca,cal:cal,critPending:!!(P.crit&&P.crit.loading)}}
function opsHtml(id,p){var P=S.p2||{},o=otherScores(id,p,P),h='<div class="opi">Other ways to predict it:</div>';
  function row(name,v,note){var off=o.tier1&&v!=null?(note?' · ':'')+'off by '+Math.abs(v-o.actual).toFixed(1):'';
    h+='<div class="opr"><span><b>'+name+'</b><span class="opn">'+note+off+'</span></span><span class="opv"'+(v!=null?' style="color:'+scoreColor(v)+'"':'')+'>'+(v!=null?v.toFixed(1):'—')+'</span></div>'}
  row('Current',o.form,'Half history, half flavor');
  row('History only',o.hist,'Same line, producer, style and country');
  row('Flavor only',o.flav,o.flav!=null?'Your flavor model':'No flavor profile yet');
  row('Community rating',o.comm,o.comm!=null?'via Wine-Searcher, 1–5':'No community rating');
  row('Critics adjusted',o.ca,o.ca!=null?'Critic average converted to how you rate':o.cal.n<10?'Learning how critics compare to you: '+o.cal.n+' of 10 so far':o.critPending?'Waiting for critic scores':'No critic scores');
  return h}
function logPred(id,p){if(p.tier===1)return;var P=S.p2||{},o=otherScores(id,p,P),L=lsGet('predlog',{}),k=norm(id.winery)+'|'+norm(id.wine_name)+'|'+(id.vintage||'');
  L[k]={t:Date.now(),form:+o.form.toFixed(2),hist:o.hist!=null?+o.hist.toFixed(2):null,flav:o.flav!=null?+o.flav.toFixed(2):null,ca:o.ca!=null?+o.ca.toFixed(2):null};lsSet('predlog',L)}
// ---- Wishlist (kept on this phone) ----
function wl(){return lsGet('wish',[])}
function wlKey(id){return norm(id.winery)+'|'+norm(id.wine_name)+'|'+(id.vintage||'')}
function inWish(id){var k=wlKey(id);return wl().some(function(w){return w.k===k})}
function wishCount(){var b=document.getElementById('wlink');if(b)b.textContent='★ Wishlist ('+wl().length+')'}
function showWish(){sideOpen();var L=wl(),h='<button class="back" onclick="sideBack()">← Back</button><div class="card"><div class="st">Wishlist</div>';
  if(!L.length)h+='<div class="su">Nothing saved yet. Tap “Save to wishlist” on any whiskey.</div>';
  L.forEach(function(w,i){h+='<div class="wli"><span class="wlt"><b>'+esc(w.wine_name)+'</b><span class="muted">'+esc([w.winery,w.vintage,w.price?'$'+w.price+' on the list':null,new Date(w.at).toLocaleDateString()].filter(Boolean).join(' · '))+'</span></span><span class="wls" style="color:'+scoreColor(w.score)+'">'+w.score.toFixed(1)+'</span><button class="wlx" onclick="rmWish('+i+')" aria-label="Remove">✕</button></div>'});
  document.getElementById('out').innerHTML=h+'</div>';scrollTo(0,0)}
// ---- Share card (image) ----
function wrapText(g,t,x,y,maxW,lh,maxLines){var words=String(t||'').split(' '),line='',n=0;
  for(var i=0;i<words.length;i++){var test=line?line+' '+words[i]:words[i];if(g.measureText(test).width>maxW&&line){n++;if(n===maxLines){g.fillText(line+'…',x,y);return y+lh}g.fillText(line,x,y);y+=lh;line=words[i]}else line=test}
  if(line){g.fillText(line,x,y);y+=lh}return y}
async function shareCard(){var id=identity(),p=predict(id,CACHE),P=S.p2||{},W=1080,H=1350,cv=document.createElement('canvas');cv.width=W;cv.height=H;var g=cv.getContext('2d'),F='system-ui,-apple-system,Segoe UI,Roboto,sans-serif';
  g.fillStyle='#17120d';g.fillRect(0,0,W,H);
  var img=new Image(),src=S.data||listImg(id),gray=!S.data&&LIMO;if(src)await new Promise(function(r){img.onload=r;img.onerror=r;img.src=src});var ph=470;
  if(img.width){var sc=Math.max(W/img.width,ph/img.height),iw=img.width*sc,ih=img.height*sc;g.save();g.beginPath();g.rect(0,0,W,ph);g.clip();if(gray)g.filter='grayscale(1) brightness(.8)';g.drawImage(img,(W-iw)/2,(ph-ih)/2,iw,ih);g.restore();
    var gr=g.createLinearGradient(0,ph-220,0,ph);gr.addColorStop(0,'rgba(26,20,16,0)');gr.addColorStop(1,'#17120d');g.fillStyle=gr;g.fillRect(0,ph-220,W,220)}
  var cx=W/2,cy=575,col=scoreColor(p.score);g.lineWidth=22;g.lineCap='round';g.strokeStyle='#3a2d20';g.beginPath();g.arc(cx,cy,112,0,Math.PI*2);g.stroke();
  g.strokeStyle=col;g.beginPath();g.arc(cx,cy,112,-Math.PI/2,-Math.PI/2+Math.PI*2*Math.max(0.01,Math.min(1,p.score/5)));g.stroke();
  g.textAlign='center';g.fillStyle='#fff';g.font='bold 92px '+F;g.fillText(p.score.toFixed(1),cx,cy+32);
  g.font='600 28px '+F;g.fillStyle=p.tier===1?'#d9c7a7':CONF_COLOR[p.confidence];g.fillText(p.tier===1?'MY RATING':'MY PREDICTED SCORE',cx,cy+160);
  g.fillStyle='#f5ede0';g.font='bold 54px '+F;var y=wrapText(g,id.wine_name,cx,cy+240,960,62,2);
  g.fillStyle='#b5a892';g.font='32px '+F;y=wrapText(g,[id.winery,id.vintage?id.vintage+' yr':'',id.region].filter(Boolean).join(' · '),cx,y+6,960,40,2);
  var V=P.viv,comm=P.comm&&P.comm.found?Math.round(P.comm.rating*20):P.savedComm?Math.round(P.savedComm*20):null,ex=P.crit&&P.crit.avg?P.crit.avg:null,dw=drinkWindow(id,p);
  var stats=[['COMMUNITY',comm!=null?String(comm):'—'],['CRITICS',ex!=null?String(ex):'—'],['SERVE',P.rules&&P.rules.serve?P.rules.serve.how.split(',')[0]:'—']];y+=40;
  stats.forEach(function(s,i){var x=W*(i+0.5)/3;g.fillStyle='#9b8f7f';g.font='600 24px '+F;g.fillText(s[0],x,y);g.fillStyle='#f5ede0';g.font='bold 46px '+F;g.fillText(s[1],x,y+56)});
  y+=120;if(P.rules&&P.rules.pairings&&P.rules.pairings.length){g.fillStyle='#9b8f7f';g.font='600 24px '+F;g.fillText('PAIRS WITH',cx,y);g.fillStyle='#e8dcc8';g.font='32px '+F;y=wrapText(g,P.rules.pairings.slice(0,3).join(' · '),cx,y+48,960,40,2)}
  var Hh=Math.min(H,y+90);g.fillStyle='#6b5f4f';g.font='24px '+F;g.fillText('The Dram Room',cx,Hh-34);var c2=document.createElement('canvas');c2.width=W;c2.height=Hh;c2.getContext('2d').drawImage(cv,0,0);cv=c2;
  var blob=await new Promise(function(r){cv.toBlob(r,'image/png')}),name=('dram-'+id.winery+'-'+id.wine_name+(id.vintage?'-'+id.vintage:'')).replace(/[^a-z0-9]+/gi,'-').toLowerCase()+'.png',file=new File([blob],name,{type:'image/png'});
  SHR={blob:blob,file:file,name:name,title:id.wine_name};var u=URL.createObjectURL(blob),ov=document.createElement('div');ov.id='shov';
  ov.innerHTML='<div class="shb"><img src="'+u+'"><div class="acts">'+(navigator.canShare&&navigator.canShare({files:[file]})?'<button class="act" onclick="shareGo()">↗ Share</button>':'')+'<button class="act" onclick="shareSave()">⤓ Save image</button><button class="act" onclick="shareClose()">✕ Close</button></div></div>';
  ov.onclick=function(e){if(e.target===ov)shareClose()};document.body.appendChild(ov)}
var SHR=null;
async function shareGo(){if(!SHR)return;try{await navigator.share({files:[SHR.file],title:SHR.title})}catch(e){if(e&&e.name!=='AbortError')shareSave()}}
function shareSave(){if(!SHR)return;var a=document.createElement('a');a.href=URL.createObjectURL(SHR.blob);a.download=SHR.name;document.body.appendChild(a);a.click();a.remove()}
function shareClose(){var o=document.getElementById('shov');if(o)o.remove()}
// ---- Grape + region average (typical miss 0.52 across 768 rated wines) ----
function capW(s){return String(s||'').split(' ').map(function(w){return w?w.charAt(0).toUpperCase()+w.slice(1):w}).join(' ')}
function grapeOfId(id,p){return gOf([id.wine_name,id.style,id.grapeHint].join(' '))||(p.variety&&GRAPES.indexOf(p.variety)>=0?p.variety:null)}
function grapeRegion(id,p){var g=grapeOfId(id,p);if(!g)return null;var key=norm(id.winery)+'|'+norm(id.wine_name),reg=norm(String(id.region||'').split(',').pop());
  var same=CACHE.filter(function(e){return e.your_rating!=null&&norm(e.winery)+'|'+norm(e.wine_name)!==key&&gOf(e.wine_name+' '+(e.regional_wine_style||''))===g});
  var both=reg?same.filter(function(e){return norm(String(e.region||'').split(',').pop())===reg}):[],L=both.length>=3?both:same;if(!L.length)return null;
  return {v:L.reduce(function(s,e){return s+e.your_rating},0)/L.length,n:L.length,label:(both.length>=3?String(id.region).split(',').pop().trim()+' ':'')+capW(g)}}
var TSTY=[];
function tGrape(e){return e.regional_wine_style||'Not listed'}
function tAvg(L){var r=L.filter(function(x){return x.your_rating!=null});return r.length?r.reduce(function(s,x){return s+x.your_rating},0)/r.length:null}
function pieSvg(G,total){var a=-Math.PI/2,h='<svg viewBox="0 0 220 220" class="pie" role="img" aria-label="Pie chart">';
  if(G.length===1)return h+'<circle cx="110" cy="110" r="100" fill="'+TPAL[0]+'" onclick="tPick(0)"><title>'+esc(G[0].k)+': '+G[0].n+'</title></circle></svg>';
  G.forEach(function(x,i){var f=x.n/total,b=a+f*Math.PI*2,large=f>0.5?1:0,x1=110+100*Math.cos(a),y1=110+100*Math.sin(a),x2=110+100*Math.cos(b),y2=110+100*Math.sin(b);
    h+='<path d="M110,110 L'+x1.toFixed(2)+','+y1.toFixed(2)+' A100,100 0 '+large+' 1 '+x2.toFixed(2)+','+y2.toFixed(2)+' Z" fill="'+(x.other?TOTHER:TPAL[i])+'" stroke="#221a12" stroke-width="2" onclick="tPick('+i+')"><title>'+esc(x.k)+': '+x.n+' wines ('+Math.round(f*100)+'%)</title></path>';a=b});
  return h+'</svg>'}
var RMAP={};
// ---- Taste profile ----
var TPAL=['#d98e2b','#c49434','#7f65bd','#6a9c48','#d4788f','#3a8fd4'],TOTHER='#6b6257',TP=null,PREV=null;
var TDIM=[['country','Countries'],['region','Regions'],['type','Categories'],['grape','Styles'],['flavor','Flavors']],TRANK={country:1,region:2};
function rPath(e){if(e._rp)return e._rp;var raw=String(e.region||'').trim(),p,gen=false;
  if(!raw)p=['Not listed'];else{var parts=raw.split(','),nm=parts[0].trim(),m=RMAP[norm(nm)];
    if(!m&&parts.length>1){var lp=parts[parts.length-1].trim(),m2=RMAP[norm(lp)];if(m2)m=[m2[0],m2[1]===0?lp:(m2[1]||lp)]}
    if(!m)p=[nm];else if(m[1]===0){p=[m[0]];gen=true}else{p=[m[0]];if(m[1])p.push(m[1]);else if(norm(nm)!==norm(m[0]))p.push(nm)}}
  p.gen=gen;e._rp=p;return p}
function tKey(e,d){if(d==='grape')return tGrape(e);if(d==='country')return e.country||'Not listed';if(d==='type')return e.wine_type||'Not listed';
  var p=rPath(e);if(d==='region')return p[0];return p[1]||(p.gen?p[0]+' (general)':p[0])}
function tSet(){return CACHE.filter(function(e){return TP.f.every(function(f){var k=tKey(e,f.d);return f.other?f.keys.indexOf(k)>=0:k===f.k})})}
function tGroups(set,d){var m={};set.forEach(function(e){var k=tKey(e,d);(m[k]=m[k]||[]).push(e)});
  var arr=Object.keys(m).map(function(k){return {k:k,n:m[k].length,avg:tAvg(m[k])}}).sort(function(a,b){return b.n-a.n||a.k.localeCompare(b.k)});
  var top=arr.slice(0,6),rest=arr.slice(6);if(rest.length){var n=0,keys=[];rest.forEach(function(x){n+=x.n;keys.push(x.k)});top.push({k:'Other ('+rest.length+')',n:n,avg:tAvg(set.filter(function(e){return keys.indexOf(tKey(e,d))>=0})),other:true,keys:keys})}
  return top}
function tAvail(){var used=TP.f.filter(function(f){return !f.other}).map(function(f){return f.d}),hi=0;used.forEach(function(d){if(TRANK[d]>hi)hi=TRANK[d]});
  return TDIM.filter(function(t){return used.indexOf(t[0])<0&&!(TRANK[t[0]]&&TRANK[t[0]]<hi)})}
function sideOpen(){if(!PREV)PREV={S:S,MENU:MENU,y:scrollY};S=null;MENU=null}
function sideBack(){var p=PREV;PREV=null;TP=null;if(p&&p.S){S=p.S;render();setTimeout(function(){scrollTo(0,p.y)},0)}else if(p&&p.MENU){MENU=p.MENU;renderMenu();setTimeout(function(){scrollTo(0,p.y)},0)}else{document.getElementById('out').innerHTML='';scrollTo(0,0)}}
function showTaste(){sideOpen();TP={d:'country',f:[]};renderTaste()}
var TRT={};
var TRN=[['Peat','None','Heavy','peatier','less peaty'],['Smoke','None','Heavy','smokier','less smoky'],['Maritime','Inland','Coastal','more coastal','less briny'],['Nutty','Light','Nutty','nuttier','less nutty'],['Sherry','None','Sherried','more sherried','less sherried'],['Fruit','Dry','Fruity','fruitier','less fruity'],['Spice','Soft','Spicy','spicier','softer'],['Sweet','Dry','Sweet','sweeter','drier'],['Floral','Plain','Floral','more floral','less floral']];
var OLDW={};
function traitsEst(e){var f=flavorOf(e);if(!f)return null;return AX.map(function(k){return Math.max(1,Math.min(5,1+0.8*Number(f[k]||0)))})}
var VT={v:{},t:{}},VTP=null;
function loadVT(){return fetch('/api/tastes',{cache:'no-store'}).then(function(r){return r.json()}).then(function(j){if(j&&j.t){VT=j;VTP=null;if(TP&&TP.d==='flavor'&&document.querySelector('.tp .tabs'))renderTaste()}}).catch(function(){})}
loadVT();
function vtWid(u){u=String(u||'');var m=u.match(/\/w\/(\d+)/);if(m)return m[1];m=u.match(/\/wines\/(\d+)/);return m?VT.v[m[1]]:null}
function tasteOf(e){var w=e&&vtWid(e.wine_url);return w?VT.t[w]||null:null}
function vtTot(d){var n=0;for(var g in d.g)n+=d.g[g];return n}
var VFRUIT=['black_fruit','red_fruit','citrus_fruit','tree_fruit','tropical_fruit','dried_fruit'];
function vtShares(d){var n=vtTot(d),g=d.g,f=0;if(n<10)return null;VFRUIT.forEach(function(k){f+=g[k]||0});return [f/n,(g.oak||0)/n,((g.earth||0)+(g.microbio||0))/n]}
function vtPct(){if(VTP)return VTP;var cols=[[],[],[]];for(var w in VT.t){var x=vtShares(VT.t[w]);if(x)x.forEach(function(v,i){cols[i].push(v)})}cols.forEach(function(c){c.sort(function(a,b){return a-b})});VTP=cols;return cols}
function vtRank(c,v){if(c.length<2)return 3;var lo=0,hi=c.length;while(lo<hi){var md=(lo+hi)>>1;if(c[md]<v)lo=md+1;else hi=md}return 1+4*lo/(c.length-1)}
function traitsOf(e){return traitsEst(e)}
function dvRow(label,w){var c=w>=0?'#4ade80':'#ef4444',wd=Math.max(1.5,Math.min(50,Math.abs(w)/0.5*50));return '<span>'+esc(label)+'</span><span class="dv"><i style="'+(w>=0?'left:50%':'right:50%')+';width:'+wd.toFixed(1)+'%;background:'+c+'"></i></span><span class="dvx" style="color:'+c+'">'+(w>=0?'+':'−')+Math.abs(w).toFixed(2)+'</span>'}
function notesHtml(set){return ''}
function moveHtml(set){var R=[];var NV=0;set.forEach(function(e){if(e.your_rating==null)return;var t=traitsOf(e);if(t){R.push({t:t,r:Number(e.your_rating)});if(t.viv)NV++}});
  var h='<div class="st" style="margin-top:6px">What moves your score</div>';
  if(R.length<8)return h+'<div class="pn">Rate a few more whiskeys here to see what moves your score.</div>';
  var n=TRN.length,lam=3,mu=0,m=[],a,b,j;R.forEach(function(x){mu+=x.r});mu/=R.length;
  for(j=0;j<n;j++){var sm=0;R.forEach(function(x){sm+=x.t[j]});m.push(sm/R.length)}
  var M=[];for(a=0;a<n;a++){var row=[];for(b=0;b<n;b++){var v=a===b?lam:0;R.forEach(function(x){v+=(x.t[a]-m[a])*(x.t[b]-m[b])});row.push(v)}var bv=0;R.forEach(function(x){bv+=(x.t[a]-m[a])*(x.r-mu)});row.push(bv);M.push(row)}
  for(var c=0;c<n;c++){var pv=c;for(a=c+1;a<n;a++)if(Math.abs(M[a][c])>Math.abs(M[pv][c]))pv=a;var tmp=M[c];M[c]=M[pv];M[pv]=tmp;
    for(a=0;a<n;a++)if(a!==c){var f=M[a][c]/M[c][c];for(b=0;b<=n;b++)M[a][b]-=f*M[c][b]}}
  var W=M.map(function(r,i){return r[n]/r[i]}),mx=Math.max.apply(null,W.map(function(w){return Math.abs(w)}));
  if(!(mx>0.005))return h+'<div class="pn">The whiskeys here are too alike in flavor to tell what moves your score.</div>';
  var sse=0,sst=0;R.forEach(function(x){var pr=mu;for(j=0;j<n;j++)pr+=W[j]*(x.t[j]-m[j]);sse+=(x.r-pr)*(x.r-pr);sst+=(x.r-mu)*(x.r-mu)});var r2=sst>0?Math.max(0,1-sse/sst):0,pc=Math.round(r2*100);
  var ord=W.map(function(w,i){return i}).sort(function(x,y){return W[y]-W[x]});
  h+='<div class="pn" style="margin:0 0 8px">Style explains '+(pc<1?'under 1%':'about '+pc+'%')+' of the differences in your ratings here.</div>';
  h+='<div class="dvg">'+ord.map(function(i){return dvRow(TRN[i][0],W[i])}).join('')+'</div>';
  return h+'<div class="pn" style="margin-top:8px">Rating points per step up the 1–5 scale, with the other traits held equal. A full bar would be half a point. Based on '+R.length+' rated wines: '+NV+' rated whiskeys, from their flavor profiles.</div>'}
function traitHtml(set){var all=[],love=[],top=[];set.forEach(function(e){var t=traitsOf(e);if(!t)return;all.push(t);if(e.your_rating!=null&&e.your_rating>=4)love.push(t);if(e.your_rating!=null&&e.your_rating>=4.5)top.push(t)});
  if(all.length<5)return '';var mean=function(L,i){var s=0;L.forEach(function(t){s+=t[i]});return s/L.length},showL=love.length>=5,showT=top.length>=5,up=[],dn=[];
  var h='<div class="st" style="margin-top:16px">Your style</div><div class="trl"><span><i class="trd o"></i>All whiskeys ('+all.length+')</span>'+(showL?'<span><i class="trd f"></i>4.0+ ('+love.length+')</span>':'')+(showT?'<span><i class="trd t"></i>4.5+ ('+top.length+')</span>':'')+'</div>';
  TRN.forEach(function(n,i){var a=mean(all,i),b=showL?mean(love,i):null,c=showT?mean(top,i):null,pa=(a-1)/4*100,pb=b!=null?(b-1)/4*100:null,pc=c!=null?(c-1)/4*100:null,d=b!=null?b-a:0,ext=[pa,pb,pc].filter(function(v){return v!=null}),lo=Math.min.apply(null,ext),hi=Math.max.apply(null,ext);
    if(d>=0.12)up.push(n[3]);else if(d<=-0.12)up.push(n[4]);
    h+='<div class="trr"><div class="trh"><b>'+n[0]+'</b></div><div class="trt">'+(ext.length>1?'<i class="trln" style="left:'+lo+'%;width:'+(hi-lo)+'%"></i>':'')+'<i class="trd o" style="left:'+pa+'%" title="Everything: '+a.toFixed(1)+' of 5"></i>'+(pb!=null?'<i class="trd f" style="left:'+pb+'%" title="Your favorites: '+b.toFixed(1)+' of 5"></i>':'')+(pc!=null?'<i class="trd t" style="left:'+pc+'%" title="Your 4.5+ whiskeys: '+c.toFixed(1)+' of 5"></i>':'')+'</div><div class="tre"><span>'+n[1]+'</span><span>'+n[2]+'</span></div></div>'});
  if(showL)h+='<div class="pn" style="margin-top:6px">'+(up.length?'Your favorites lean '+(up.length>1?up.slice(0,-1).join(', ')+(up.length>2?',':'')+' and '+up[up.length-1]:up[0])+'.':'Your favorites look like everything else you drink.')+' From each whiskey’s flavor profile.</div>';
  else h+='<div class="pn" style="margin-top:6px">From each whiskey’s flavor profile. Rate more whiskeys here to see where your favorites land.</div>';
  return h}
// The Dram Room taste screen (same layout as the original app): pie by country/region/style/distillery, flavor model, favorites vs everything, words, top flavors
var WPAL=['#d98e2b','#f0c987','#a3894f','#8a4b12','#c9a14a','#b5a892','#6b8f5a','#9b6b43','#5f7480','#7d5a3c'];
var WCANON={peaty:'peat',peated:'peat',smokey:'smoke',smoky:'smoke',smoked:'smoke',bitey:'bite',biting:'bite',spicy:'spice',spiced:'spice',nutty:'nut',nuts:'nut',sweetness:'sweet',fruity:'fruit',fruits:'fruit',salty:'salt',briny:'brine',oily:'oil',honeyed:'honey',syrupy:'syrup',buttery:'butter',creamy:'cream',woody:'wood',oaky:'oak',malty:'malt',grassy:'grass',earthy:'earth',chocolatey:'chocolate',citrusy:'citrus'};
var AXW={peat:'peat',smoke:'smoke',maritime:'maritime',nutty:'nut',sherry:'sherry',fruit:'fruit',spice:'spice',sweet:'sweet',floral:'floral'};
function wFmt(x){return x==null||isNaN(x)?'–':Number(x).toFixed(1)}
function wTKey(e,d){if(d==='country')return e.country||'Unknown';if(d==='region')return e.region&&e.region!==e.country?e.region:null;if(d==='style')return e.regional_wine_style||'Unknown';return e.winery||e.distillery||'Unknown'}
function wSet(){return (CACHE||[]).filter(function(e){return e.your_rating!=null&&TP.f.every(function(f){return f.keys?f.keys.indexOf(wTKey(e,f.d))>=0:wTKey(e,f.d)===f.k})})}
function wNoteWords(e){var t=String(e.your_notes||'').replace(/(^|\.\s*)Vibe:[^.]*/g,' ');var S={};
  t.toLowerCase().split(/[^a-z]+/).forEach(function(w){if(w.length<3)return;w=WCANON[w]||(w.length>4&&/s$/.test(w)&&!/ss$/.test(w)?w.slice(0,-1):w);S[w]=1});return Object.keys(S)}
function wPie(G,total){var a=-Math.PI/2,h='<svg viewBox="0 0 220 220" class="pie">';if(G.length===1)return h+'<circle cx="110" cy="110" r="100" fill="'+WPAL[0]+'" onclick="tPick(0)"/></svg>';
  G.forEach(function(g,i){var s=g.n/total*Math.PI*2,b=a+s,x1=110+100*Math.cos(a),y1=110+100*Math.sin(a),x2=110+100*Math.cos(b),y2=110+100*Math.sin(b);h+='<path d="M110 110 L'+x1.toFixed(1)+' '+y1.toFixed(1)+' A100 100 0 '+(s>Math.PI?1:0)+' 1 '+x2.toFixed(1)+' '+y2.toFixed(1)+' Z" fill="'+WPAL[i%WPAL.length]+'" stroke="#17120d" stroke-width="1.5" onclick="tPick('+i+')"/>';a=b});return h+'</svg>'}
function wDiv(rows){return '<div class="diverge">'+rows.map(function(c){var w=c[1],col=w>=0?'#4ade80':'#ef4444';return '<div>'+c[0]+'</div><div class="dv"><i style="'+(w>=0?'left:50%':'right:50%')+';width:'+Math.max(1.5,Math.min(50,Math.abs(w)/0.5*50)).toFixed(1)+'%;background:'+col+'"></i></div><div class="pps" style="color:'+col+'">'+(w>=0?'+':'−')+Math.abs(w).toFixed(2)+'</div>'}).join('')+'</div>'}
function wWords(set){var R=set.map(function(e){return {w:wNoteWords(e),r:Number(e.your_rating),f:flavorOf(e)||{}}}),W=R.filter(function(x){return x.w.length});
  var h='<div class="sec">Words in your notes that move your score</div><div class="card" style="margin-top:0">';
  if(W.length<8)h+='<div class="small muted">Write first impressions or tasting notes for a few more whiskeys to see which words go with your higher scores.</div>';
  else{var my=avg(W.map(function(x){return x.r})),A={},C=[];W.forEach(function(x,i){x.w.forEach(function(k){(A[k]=A[k]||[]).push(i)})});
    Object.keys(A).forEach(function(k){var L=A[k];if(L.length<2||W.length-L.length<2)return;var a=avg(L.map(function(i){return W[i].r})),b=(my*W.length-a*L.length)/(W.length-L.length);C.push([k,(a-b)*L.length/(L.length+3),L.length])});
    C.sort(function(a,b){return b[1]-a[1]});var up=C.filter(function(c){return c[1]>=0.03}).slice(0,6),dn=C.filter(function(c){return c[1]<=-0.03}).slice(-5);
    if(!up.length&&!dn.length)h+='<div class="small muted">No word stands out yet.</div>';
    else h+=wDiv(up.concat(dn).map(function(c){return [esc(c[0].charAt(0).toUpperCase()+c[0].slice(1))+' <span class="muted small">('+c[2]+')</span>',c[1]]}))+'<div class="small muted" style="margin-top:8px">How much higher or lower you rate whiskeys when you used that word, versus the rest, pulled toward zero for words you used only a few times. (n) = how many whiskeys. A full bar would be half a point. From your own first impressions and tasting notes on '+W.length+' rated whiskeys.</div>'}
  h+='</div>';
  var F=R.filter(function(x){return x.r>=4});h+='<div class="sec">Your 4.0+ whiskeys most often taste of</div><div class="card" style="margin-top:0">';
  if(F.length<3)h+='<div class="small muted">Rate at least 3 whiskeys 4.0 or higher to see this (you have '+F.length+').</div>';
  else{var av={};AX.forEach(function(k){av[k]=avg(F.map(function(x){return Number(x.f[k]||0)}))});var top=AX.filter(function(k){return av[k]>=2}).sort(function(a,b){return av[b]-av[a]}),skip={};top.forEach(function(k){skip[AXW[k]]=1});
    var cnt={};F.forEach(function(x){x.w.forEach(function(w){cnt[w]=(cnt[w]||0)+1})});var tw=Object.keys(cnt).filter(function(w){return !skip[w]}).sort(function(a,b){return cnt[b]-cnt[a]}).slice(0,6);
    h+='<div>'+(top.length?top.map(function(k){return '<span class="tagc">'+AXL[k]+' · '+wFmt(av[k])+'</span>'}).join(''):'<span class="muted small">No flavor stands out.</span>')+'</div>'+(tw.length?'<div class="small muted" style="margin-top:4px">In your words: '+tw.map(esc).join(', ')+'</div>':'')+'<div class="small muted" style="margin-top:8px">Average flavor (0–5) across your '+F.length+' whiskeys rated 4.0 or higher, strongest first; flavors under 2 left out.</div>'}
  return h+'</div>'}
function renderTaste(){if(['country','region','style','brand','flavor'].indexOf(TP.d)<0)TP.d='country';
  var set=wSet(),h='<button class="back" onclick="sideBack()">← Back</button><div class="name wtn">Your taste</div><div class="muted small">'+set.length+' rated whiskeys'+(set.length?', average '+wFmt(avg(set.map(function(e){return e.your_rating}))):'')+'.</div>';
  h+='<div class="tabs5">'+[['country','Countries'],['region','Regions'],['style','Styles'],['brand','Distilleries'],['flavor','Flavors']].map(function(t){return '<button onclick="tDim(\''+t[0]+'\')" class="'+(TP.d===t[0]?'on':'')+'">'+t[1]+'</button>'}).join('')+'</div>';
  if(TP.f.length)h+='<div class="crumb"><button onclick="tCrumb(0)">All</button>'+TP.f.map(function(f,i){return ' › <button onclick="tCrumb('+(i+1)+')">'+esc(f.k||'Other')+'</button>'}).join('')+'</div>';
  if(TP.d!=='flavor'){var m={},nk=0;set.forEach(function(e){var k=wTKey(e,TP.d);if(k==null){nk++;return}(m[k]=m[k]||[]).push(e)});
    var G=Object.keys(m).map(function(k){return {k:k,n:m[k].length,a:avg(m[k].map(function(e){return e.your_rating}))}}).sort(function(a,b){return b.n-a.n||b.a-a.a});
    if(G.length>8){var rest=G.slice(7);G=G.slice(0,7).concat([{k:'Other',other:true,n:rest.reduce(function(s,x){return s+x.n},0),a:avg([].concat.apply([],rest.map(function(r){return m[r.k]})).map(function(e){return e.your_rating})),keys:rest.map(function(r){return r.k})}])}
    TP.G=G;
    h+='<div class="card">'+(G.length?wPie(G,set.length-nk):'<div class="muted small">None of these list a region.</div>')+G.map(function(g,i){return '<div class="leg" onclick="tPick('+i+')"><i style="background:'+WPAL[i%WPAL.length]+'"></i><div>'+esc(g.k)+'</div><div class="muted small">×'+g.n+'</div><div class="sc" style="font-size:16px;color:'+scoreColor(g.a)+'">'+wFmt(g.a)+'</div></div>'}).join('')+(nk?'<div class="small muted" style="margin-top:8px">'+nk+' without a named region aren’t shown (Japan, Ireland, and most countries outside Scotland and the US don’t use them).</div>':'')+'<div class="small muted" style="margin-top:8px">Tap a slice or row to dig in.</div></div>'}
  else{var L=(CACHE||[]).filter(function(e){return e.your_rating!=null&&flavorOf(e)}),M=modelFor(L);
    if(M){var Wt=M.weights,ys=L.map(function(e){return e.your_rating}),mu=avg(ys),ss=0,sr=0;L.forEach(function(e,i){var p=M.predict(flavorOf(e));ss+=Math.pow(ys[i]-mu,2);sr+=Math.pow(ys[i]-p,2)});var pc=ss>0?Math.round(Math.max(0,1-sr/ss)*100):null;
      h+='<div class="sec">What moves your score (all ratings)</div><div class="card" style="margin-top:0">'+(pc!=null?'<div class="small muted" style="margin:0 0 8px">Flavor explains '+(pc<1?'under 1%':'about '+pc+'%')+' of the differences in your ratings.</div>':'');
      h+=wDiv(AX.slice().sort(function(a,b){return Wt[b]-Wt[a]}).map(function(k){return [AXL[k],Wt[k]]}))+'<div class="small muted" style="margin-top:8px">Rating points per step up the 0–5 flavor scale, with the other flavors held equal. A full bar would be half a point. Based on '+L.length+' rated whiskeys.</div></div>'}
    else h+='<div class="card"><div class="small muted">Rate a few more whiskeys to see what moves your score.</div></div>'}
  var fav=set.filter(function(e){return e.your_rating>=3.8}),fv=function(e,k){var f=flavorOf(e);return f?Number(f[k]||0):null},av2=function(L,k){return avg(L.map(function(e){return fv(e,k)}).filter(function(v){return v!=null}))};
  h+='<div class="sec">Your style: favorites vs everything</div><div class="card" style="margin-top:0"><div class="small muted"><span style="color:#4ade80">●</span> Favorites (3.8+, '+fav.length+') &nbsp; <span style="color:#b5a892">●</span> Everything ('+set.length+')</div>';
  AX.forEach(function(k){var a=av2(fav,k),b=av2(set,k);h+='<div class="sl"><div class="h"><span>'+AXL[k]+'</span><span>'+wFmt(a)+' vs '+wFmt(b)+'</span></div><div class="tr">'+(b!=null?'<div class="d" style="left:'+(b*20)+'%;background:#b5a892"></div>':'')+(a!=null?'<div class="d" style="left:'+(a*20)+'%;background:#4ade80"></div>':'')+'</div></div>'});h+='</div>';
  h+=wWords(set);
  h+='<div class="sec">Try next</div><div class="card" style="margin-top:0"><div id="trynext" data-k="'+esc(tryKey())+'"><span class="muted">…</span></div></div>';
  document.getElementById('out').innerHTML='<div class="wt">'+h+'</div>';scrollTo(0,0);loadTry(set)}

function tDim(d){TP.d=d;renderTaste()}
function tPick(i){var x=TP.G[i];if(!x)return;TP.f.push(x.other?{d:TP.d,other:true,keys:x.keys}:{d:TP.d,k:x.k});renderTaste()}
function tCrumb(n){TP.f=TP.f.slice(0,n);renderTaste()}
// ---- Your bar ----
var CROWS=[];
function cellarCountAll(){var n=0;CELLAR.forEach(function(e){n+=Number(e.cellar_count||1)});return n}
function cellarLink(){var b=document.getElementById('clink');if(b)b.textContent='▤ Your bar ('+cellarCountAll()+')'}
function isDisplayOnly(r){var e=r.e||r,p=(typeof PROFILE!=='undefined'&&PROFILE.display_only)||'';if(!p)return false;try{return new RegExp(p,'i').test((e.winery||'')+' '+(e.wine_name||''))}catch(x){return false}}
function showCellar(){sideOpen();
  CROWS=CELLAR.map(function(e,i){var read={winery:e.winery||'',wine_name:e.wine_name||'',vintage:e.vintage?Number(e.vintage):null,region:e.region||'',grape:''},ms=matchLabel(read,IDX),v=verdict(ms);
    var st={data:'',read:read,matches:ms,verdict:v,pick:(ms.length&&ms[0].score>=0.7)?0:-1,vintage:read.vintage,ms:0,model:'',note:'',fromCellar:true,userPicked:true};
    var id=identityOf(st),p=predict(id,CACHE),dw=drinkWindow(id,p),u=dw?(dw.past?0:dw.hold?2:1):3;return {i:i,e:e,st:st,id:id,p:p,dw:dw,u:u}});
  var L=CROWS.slice().sort(function(a,b){return a.u-b.u||b.p.score-a.p.score}),n=cellarCountAll();
  var h='<button class="back" onclick="sideBack()">← Back</button><div class="card tp"><div class="st">Your bar</div><div class="tph"><div><b>'+n+'</b><span>bottles</span></div><div><b>'+CELLAR.length+'</b><span>whiskeys</span></div></div>';
  if(!L.length)h+='<div class="su">Nothing on your bar yet.</div>';
  var LD=L.filter(isDisplayOnly),LN=L.filter(function(r){return !isDisplayOnly(r)});
  function rowH(r){var h='';var e=r.e,nm=norm(e.wine_name).indexOf(norm(e.winery))===0?e.wine_name:e.winery+' '+e.wine_name,dc=r.u===0?'#ef4444':r.u===1?'#4ade80':r.u===2?'#facc15':'#8a7d6a',dt=r.dw?(r.u===0?'Past its window':r.u===1?'Drink now · '+r.dw.text:'Hold until '+r.dw.text.split('–')[0]):'No drink window';
    h+='<button class="cli" onclick="openCellar('+r.i+')"><span class="clt"><b>'+esc(nm)+(e.vintage?' '+e.vintage:'')+'</b><span style="color:'+dc+'">'+esc(dt)+'</span>'+(e.locs&&Object.keys(e.locs).some(function(l){return l})?'<span class="cll">'+Object.keys(e.locs).map(function(l){return esc(locName(l))+' ×'+e.locs[l]}).join(' · ')+'</span>':'')+'</span>'+(Number(e.cellar_count||1)>1?'<span class="clc">×'+e.cellar_count+'</span>':'')+'<span class="wls" style="color:'+scoreColor(r.p.score)+'">'+r.p.score.toFixed(1)+'<small class="cfm">'+(r.p.tier===1?'†':{high:'★★★',medium:'★★',low:'★'}[r.p.confidence]||'')+'</small></span></button>';return h}
  LN.forEach(function(r){h+=rowH(r)});if(LD.length){h+='<div class="cdiv">✦ Display only ✦</div>';LD.forEach(function(r){h+=rowH(r).replace('class="cli"','class="cli cdo"')})}
  document.getElementById('out').innerHTML=h+'<div class="pn" style="margin-top:8px">Tap a bottle for its full card.<br>★★★ high · ★★ medium · ★ low confidence · † your previous score</div></div>';scrollTo(0,0)}
function openCellar(i){var r=CROWS.filter(function(x){return x.i===i})[0];if(!r)return;S=r.st;S.p2=null;render();scrollTo(0,0)}
// ---- Home + image zoom ----
function goHome(){PREV=null;TP=null;MENU=null;S=null;var o=document.getElementById('out');if(o)o.innerHTML='';var q=document.getElementById('tq');if(q)q.value='';scrollTo(0,0)}
document.addEventListener('click',function(e){var t=e.target;if(!t||!t.classList||!t.classList.contains('thumb')||!t.src)return;var d=document.createElement('div');d.id='imov';d.innerHTML='<img src="'+t.src+'"'+(t.classList.contains('limo')?' class="limo"':'')+'><div class="imx">Tap anywhere to close</div>';d.onclick=function(){d.remove()};document.body.appendChild(d)});
// ---- Winer quips ----
var QUIPS=['Nose first. Opinions later.','Peat is not smoke. Do keep up.','Add water if you must. Ice if you must not.','Notes of oak, brine, and quiet judgment.','Aged twelve years. Patience not included.','A dram is a measure, not a suggestion.','Neat. Like your opinions.','The angels took their share. You may have the rest.','Swirl gently. It’s not a car wash.','Cask strength. Weak excuses.','Sherry cask? How… festive.','“Smooth” is not a tasting note.','Ice is for cocktails and regrets.','Speyside: where subtlety goes to show off.','Bourbon is a feeling. Scotch is a conviction.','The age statement is not your age. Relax.','A Glencairn is not optional. Neither is posture.','Finish long. Speak briefly.','Single malt. Single-minded.','Islay called. It wants its campfire back.','Chill-filtered? How… tidy.','Rye: for when you want your whiskey to argue back.','Let it open up. You could stand to as well.','Barrel proof. Barrel-strength opinions.','The best whiskey is the one you didn’t have to share.','A few drops of water. Not a splash. We’re not barbarians.','Vanilla, caramel, and a faint whiff of superiority.','Every bottle tells a story. Some are just long-winded.','Japanese whisky: patience, perfected, priced accordingly.','Never rush a dram. Or a decision about one.','Shots are for photographs.','Sip deliberately. Judge immediately.'];
var QI=-1;
function quipPool(){var p=QUIPS.slice();try{if(IDX&&IDX.list)p.push(IDX.list.length+' whiskeys rated, and you still say “it’s smooth.”');var c=cellarCountAll();if(c)p.push(c+' bottles on the bar, and you’re looking at your phone?')}catch(e){}return p}
function newQuip(){var el=document.getElementById('quipt');if(!el)return;var p=quipPool(),i;do{i=Math.floor(Math.random()*p.length)}while(p.length>1&&i===QI);QI=i;
  el.style.opacity=0;setTimeout(function(){el.textContent=p[i];el.style.opacity=1;fitQuip()},180)}
function fitQuip(){var q=document.querySelector('.quip'),b=document.body;if(!q||!b||!b.classList.contains('home'))return;q.style.boxSizing='border-box';q.style.minHeight='0px';var d=Math.floor(innerHeight-b.getBoundingClientRect().height);q.style.minHeight=d>0?Math.floor(q.getBoundingClientRect().height+d)+'px':'0px'}addEventListener('resize',fitQuip);addEventListener('load',fitQuip);if(document.body)new MutationObserver(function(){requestAnimationFrame(fitQuip)}).observe(document.body,{attributes:true,attributeFilter:['class']});
(function(){var o=document.getElementById('out'),was=false;function u(){var h=!o.innerHTML.trim();if(h&&!was)newQuip();was=h}u();new MutationObserver(u).observe(o,{childList:true})})();
// ---- Your tasting note ----
function tnotes(){try{return JSON.parse(localStorage.getItem('tnote')||'{}')||{}}catch(e){return {}}}
function redrawFull(){var id=identity(),p=predict(id,CACHE),el=document.getElementById('full');if(el)el.innerHTML=fullCard(id,p)}
function setFull(el,h){if(S&&S.tnOpen)return;el.innerHTML=h}
function tnEdit(){if(!S)return;S.tnOpen=true;redrawFull();var t=document.getElementById('tnta');if(t){t.focus();t.setSelectionRange(t.value.length,t.value.length)}}
function tnCancel(){if(!S)return;S.tnOpen=false;redrawFull()}
(function(){var o=document.getElementById('out');function u(){document.body.classList.toggle('home',!o.innerHTML.trim())}u();new MutationObserver(u).observe(o,{childList:true})})();
// ---- Wine list ----
var WL=null;
function showList(keep){if(!IDX)return;var y=keep&&WL?WL.y:0;if(!keep||!WL)WL={q:'',s:'r',y:0};sideOpen();
  var h='<button class="back" onclick="sideBack()">← Back</button><div class="card"><div class="st">Your whiskey log</div><div id="wltab" style="display:flex;gap:6px;margin:6px 0 10px"></div><div class="tq" style="margin-top:0"><input id="wlq" placeholder="Search whiskey, brand, region, or age" value="'+esc(WL.q)+'" oninput="WL.q=this.value;renderList()"></div><div class="wlso" id="wlso"></div><div id="wlr"></div></div>';
  document.getElementById('out').innerHTML=h;renderList();scrollTo(0,y)}
function wlSort(s){if(WL.s===s)WL.d=WL.d?0:1;else{WL.s=s;WL.d=0}renderList()}
function srtBy(L,f,asc){var has=[],no=[];L.forEach(function(x){var v=f(x);(v==null||v===''||(typeof v==='number'&&isNaN(v))?no:has).push(x)});has.sort(function(a,b){var x=f(a),y=f(b),c=typeof x==='string'?x.localeCompare(y):x-y;return asc?c:-c});return has.concat(no)}
function tParse(s){if(!s)return null;s=String(s);if(/^\d{4}-\d\d-\d\d$/.test(s))s+='T12:00:00';else if(/^\d{4}-\d\d-\d\d \d\d:\d\d(:\d\d)?$/.test(s))s=s.replace(' ','T')+'Z';var v=Date.parse(s);return isNaN(v)?null:v}
function bulkT(rows){var c={},b={};rows.forEach(function(e){var u=e.updated_at;if(u)c[u]=(c[u]||0)+1});for(var k in c)if(c[k]>3)b[k]=1;return b}
function actT(e,bulk){var u=e.updated_at&&e.updated_at!==e.created_at&&!bulk[e.updated_at]?e.updated_at:null,p=null,d=tParse(e.scan_date);[e.rated_at,u].forEach(function(s){var v=tParse(s);if(v!=null&&(p==null||v>p))p=v});return p==null?d:(d!=null&&d-p>1296e5?d:p)}
function dShort(t){var d=new Date(t),o={month:'short',day:'numeric'};if(d.getFullYear()!==new Date().getFullYear())o.year='numeric';return d.toLocaleDateString('en-US',o)}
function sortLinks(opts,cur,flip){return opts.map(function(o){var on=cur===o[0],lb=on&&flip&&o[2]?o[2]:o[1];return '<a class="wlink'+(on?' on':'')+'" onclick="wlSort(\''+o[0]+'\')">'+lb+(on&&!o[2]?(flip?' ↑':' ↓'):'')+'</a>'}).join(' ')}
function renderList(){if(!WL||!IDX)return;wlTabs();if(WL.f==='scan')return renderScans();var qs=norm(WL.q||'').split(' ').filter(Boolean);
  var L=IDX.list.map(function(w,i){var r=w.vintages.filter(function(v){return v.rating!=null&&v.rating!==''}).map(function(v){return Number(v.rating)}),ys=[];
    w.vintages.forEach(function(v){var y=Number(v.vintage);if(y&&ys.indexOf(y)<0)ys.push(y)});ys.sort(function(a,b){return b-a});
    return {i:i,w:w,avg:r.length?r.reduce(function(a,b){return a+b},0)/r.length:null,n:r.length,ys:ys,t:norm(w.winery+' '+w.wine_name+' '+(w.region||'')+' '+ys.join(' '))}});
  if(qs.length)L=L.filter(function(x){return qs.every(function(q){return x.t.indexOf(q)>=0})});
  var bk=bulkT(CACHE||[]),A={};(CACHE||[]).forEach(function(e){var k=norm(e.winery)+'|'+norm(e.wine_name),t=actT(e,bk);if(t!=null&&(A[k]==null||t>A[k]))A[k]=t});L.forEach(function(x){x.at=A[x.w.key]!=null?A[x.w.key]:null});
  var sk=['r','n','y','a'].indexOf(WL.s)<0?'r':WL.s;
  L=srtBy(L,sk==='r'?function(x){return x.avg}:sk==='n'?function(x){return norm(x.w.winery+' '+x.w.wine_name)}:sk==='a'?function(x){return x.at}:function(x){return x.ys[0]||null},(sk==='n')!==!!WL.d);
  var so=document.getElementById('wlso');if(so)so.innerHTML='<span class="muted">'+L.length+' of '+IDX.list.length+' whiskeys · Sort:</span> '+sortLinks([['r','Your rating'],['n','A–Z','Z–A'],['y','Age'],['a','Recent']],sk,!!WL.d);
  var h='';L.forEach(function(x){var w=x.w,nm=norm(w.wine_name).indexOf(norm(w.winery))===0?w.wine_name:w.winery+' '+w.wine_name;
    h+='<button class="cli" onclick="openListWine('+x.i+')"><span class="clt"><b>'+esc(nm)+'</b><span class="muted" style="display:block">'+esc([w.region,x.ys.join(', '),sk==='a'&&x.at!=null?dShort(x.at):''].filter(Boolean).join(' · '))+'</span></span><span class="wls" style="color:'+(x.avg==null?'#8a7d6a':scoreColor(x.avg))+'">'+(x.avg==null?'–':x.avg.toFixed(1))+(x.n>1?'<small class="cfm">avg</small>':'')+'</span></button>'});
  var el=document.getElementById('wlr');if(el)el.innerHTML=h||'<div class="su">No whiskeys match.</div>'}
function openListWine(i){var w=IDX.list[i];if(!w)return;if(WL)WL.y=scrollY;var y=0;w.vintages.forEach(function(v){var n=Number(v.vintage);if(n>y)y=n});y=y||null;
  var read={winery:w.winery||'',wine_name:w.wine_name||'',vintage:y,region:w.region||'',grape:''},ms=matchLabel(read,IDX),v=verdict(ms);
  S={data:'',read:read,matches:ms,verdict:v,pick:(ms.length&&ms[0].score>=0.7)?0:-1,vintage:y,ms:0,model:'',note:'',fromList:true,userPicked:true};S.p2=null;render();scrollTo(0,0)}
// ---- Expert breakdown ----
var CFULL={WS:'Wine Spectator',WA:'Wine Advocate',JS:'James Suckling',WE:'Wine Enthusiast'};
function critToggle(){if(!S||!S.p2||!S.p2.crit||!S.p2.crit.avg)return;S.p2.critOpen=!S.p2.critOpen;var id=identity(),p=predict(id,CACHE),el=document.getElementById('full');if(el)el.innerHTML=fullCard(id,p)}
function critDetail(P){var c=P.crit;if(!P.critOpen||!c||!c.avg)return '';
  var L=c.list||String(c.src||'').split(' / ').map(function(t){var m=t.match(/^(.*) (\d+)$/);return m?{a:CFULL[m[1]]||m[1],s:Number(m[2])}:null}).filter(Boolean);
  return '<div class="exd">'+L.map(function(x){return '<div><span>'+esc(CFULL[x.a]||x.a)+'</span><b>'+x.s+'</b></div>'}).join('')+'<div class="exf"><span>Average of '+L.length+' critic'+(L.length===1?'':'s')+'</span><b>'+c.avg+'</b></div>'+(c.url?'<a class="exl" href="'+esc(safeUrl(c.url))+'" target="_blank" rel="noopener">See it on Wine-Searcher ↗</a>':'')+'</div>'}
// ---- Try next (per drill-down) ----
function tryCtx(set){var path=TP.f.map(function(f){return f.other?'Other ('+(f.keys||[]).slice(0,15).join(', ')+')':f.k}).join(' > ');
  var lines=['Selection: '+path,'They have had '+set.length+' whiskeys here; their average here is '+(tAvg(set)||0).toFixed(2)+'.'];
  ['grape','area','type'].forEach(function(d){if(TP.f.some(function(f){return f.d===d&&!f.other}))return;var G=tGroups(set,d).filter(function(g){return !g.other&&g.avg!=null}).slice(0,8);
    if(G.length>1)lines.push('By '+d+': '+G.map(function(g){return g.k+' ('+g.n+' wines, avg '+g.avg.toFixed(1)+')'}).join('; '))});
  var r=set.filter(function(e){return e.your_rating!=null}).sort(function(a,b){return b.your_rating-a.your_rating}),nm=function(e){return e.winery+' '+e.wine_name+(e.vintage?' '+e.vintage:'')+' = '+e.your_rating};
  if(r.length)lines.push('Their favourites here: '+r.slice(0,6).map(nm).join('; '));
  if(r.length>6)lines.push('Their least favourite here: '+r.slice(-3).map(nm).join('; '));
  var all=tGroups(CACHE,'grape').filter(function(g){return !g.other&&g.avg!=null&&g.n>=5});
  lines.push('Overall they love: '+all.filter(function(g){return g.avg>=3.45}).map(function(g){return g.k}).join(', ')+'. Overall they rate low: '+all.filter(function(g){return g.avg<=2.8}).map(function(g){return g.k}).join(', ')+'.');
  var prod={},app={};set.forEach(function(e){prod[e.winery]=1;var a=String(e.region||'').split(',')[0].trim();if(a)app[a]=(app[a]||0)+1});lines.push('Appellations they have already had here: '+Object.keys(app).map(function(a){return a+' ('+app[a]+')'}).slice(0,40).join(', '));lines.push('Producers they have already had here: '+Object.keys(prod).slice(0,50).join(', '));
  var lf=TP.f[TP.f.length-1];if(lf&&lf.other)lines.push('Only suggest whiskeys from these places or styles: '+(lf.keys||[]).join(', ')+'.');
  return lines.join('\n')}
var TRYDB={};
var TGN={};
function tgNorm(g){g=String(g||'').toLowerCase();return TGN[g]||g}
function tryCur(){var F=TP.f.filter(function(f){return !f.other}),pl=null,gr=null,lf=TP.f[TP.f.length-1];
  F.forEach(function(f){if(f.d==='grape')gr=f.k;else if(f.d!=='type')pl=f.k});
  var L=null;if(lf&&lf.other){L=[];(lf.keys||[]).forEach(function(k){(TRYDB[k]||[]).forEach(function(x){L.push(x.concat([k]))})});if(L.length<2)return null}
  else if(pl&&TRYDB[pl]){L=TRYDB[pl];if(gr){var g=tgNorm(gr);L=L.filter(function(x){return x[2].replace('~','')===g});if(L.length<2)L=null}}
  else if(!pl&&gr&&TRYDB[gr])L=TRYDB[gr];
  if(!L)return null;
  var gav={};CACHE.forEach(function(e){if(e.your_rating==null)return;var g=tgNorm(tGrape(e));(gav[g]=gav[g]||[]).push(e.your_rating)});
  var txt=CACHE.map(function(e){return norm((e.region||'')+' '+(e.winery||'')+' '+(e.wine_name||''))});
  var out=L.map(function(x){var key=norm(x[0].split(' (')[0].split(' / ')[0]),had=0;if(key.length>3)txt.forEach(function(t){if(t.indexOf(key)>=0)had++});
    var rel=x[2].charAt(0)==='~',tg=x[2].replace('~',''),a=(tg==='red blend'||tg==='rose')?null:gav[tg],avg=a&&a.length>=3?a.reduce(function(s,v){return s+v},0)/a.length:null;if(avg!=null&&a.length>=10&&avg<3)return null;
    var why=(x[4]?x[4]+' · ':'')+x[3]+(avg!=null?(rel?' · similar to '+capW(tg)+', which you rate '+avg.toFixed(1):' · you rate '+capW(tg)+' '+avg.toFixed(1)):'')+(had?' · you’ve had '+had:'');
    return {name:x[0],why:why,avg:avg==null?3:avg,had:had,o:x[4]||''}}).filter(Boolean);if(!out.length)return [];
  out.sort(function(a,b){return (a.had?1:0)-(b.had?1:0)||b.avg-a.avg});
  if(lf&&lf.other){var seen={},r=[];out.forEach(function(x){if(r.length<4&&!seen[x.o]){seen[x.o]=1;r.push(x)}});return r}
  return out.slice(0,4)}
function tryHtml(items){return items.map(function(x){return '<div class="tni"><b>'+esc(x.name)+'</b><span>'+esc(x.why)+'</span></div>'}).join('')}
function tryKey(){return 'try2|'+TP.f.map(function(f){return f.d+':'+(f.other?'other':f.k)}).join('|')}
function loadTry(set){var key=tryKey(),c=lsGet(key,null),el=document.getElementById('trynext');
  var rs=set.filter(function(e){return e.your_rating!=null}),av=tAvg(set);if(rs.length>=10&&av<3){if(el)el.innerHTML='<div class="tni"><b>Don’t try any further here</b><span>You average '+av.toFixed(1)+' across '+rs.length+' rated whiskeys in this group, so more of it likely won’t score 3.0 or better.</span></div>';return}
  var cur=tryCur();if(cur&&!cur.length){if(el)el.innerHTML='<div class="tni"><b>Don’t try any further here</b><span>The usual next steps here are styles you rate under 3.0.</span></div>';return}if(cur&&cur.length){if(el)el.innerHTML=tryHtml(cur);return}
  if(c&&Date.now()-c.t<14*864e5){if(el)el.innerHTML=tryHtml(c.items);return}
  fetch('/trynext',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({ctx:tryCtx(set)})}).then(function(r){return r.json()}).then(function(j){
    var e2=document.getElementById('trynext');if(!e2||e2.getAttribute('data-k')!==key)return;
    if(!j.items||!j.items.length){e2.innerHTML='<div class="su">No suggestions right now.</div>';return}
    lsSet(key,{t:Date.now(),items:j.items});e2.innerHTML=tryHtml(j.items)}).catch(function(){var e2=document.getElementById('trynext');if(e2)e2.innerHTML='<div class="su">Couldn’t load suggestions.</div>'})}
function gOf(t){t=' '+norm(t)+' ';for(var i=0;i<GRAPES.length;i++)if(t.indexOf(' '+GRAPES[i]+' ')>=0)return GRAPES[i];return null}
function similar(id,variety){var t=idFull(id,CACHE);if(!t.flavor)return [];var out=[],seen={};
  CACHE.forEach(function(e){if(e.your_rating==null||sameExprW(t,e))return;var f=flavorOf(e);if(!f)return;var k=norm(e.winery)+'|'+norm(e.wine_name)+'|'+(e.vintage||'');if(seen[k])return;seen[k]=1;
    var d=0;AX.forEach(function(a){d+=Math.pow(Number(t.flavor[a]||0)-Number(f[a]||0),2)});out.push({e:e,sc:-Math.sqrt(d),why:'similar flavor'})});
  out.sort(function(a,b){return b.sc-a.sc});return out.slice(0,3)}
function occColor(s){return s>=4?'#4ade80':s===3?'#EF9F27':s===2?'#D85A30':'#ef4444'}
function box(label,val,src){return val==null?'<div class="box un"><div class="bl">'+label+'</div><div class="bv ut">Not available</div><div class="bs">No source returned data</div></div>':'<div class="box"><div class="bl">'+label+'</div><div class="bv">'+esc(val)+'</div><div class="bs">'+(String(src||'').indexOf('|')>=0?esc(src).replace('|','<br><small style="font-size:.7em">')+'</small>':esc(src||''))+'</div></div>'}
// Drink window: your own list first, then a shifted window from another vintage, then a typical window by style (fit to your list's 156 windows).
var DWT=[];
function dwYears(s){return null}
function drinkWindow(id,p){return null}
function critBox(c){if(!c)return '<div class="box"><div class="bl">Expert</div><div class="bv wait">'+String.fromCharCode(8230)+'</div><div class="bs">&nbsp;</div></div>';if(c.loading)return '<div class="box"><div class="bl">Expert</div><div class="srch"><span class="dot"></span>Searching critics\u2026</div><div class="bs">'+(c.secs?c.secs+'s so far \u00b7 ':'')+'usually 1\u20135 min</div></div>';
  if(c.avg)return '<div class="box exb" onclick="critToggle()"><div class="bl">Expert ▾</div><div class="bv">'+c.avg+'</div><div class="bs">'+esc(c.src)+'</div></div>';return '<div class="box un"><div class="bl">Expert</div><div class="bv ut">\u2014</div><div class="bs">'+esc(c.none||'')+'</div></div>'}
function notesSec(P){var d=P.notes;if(!d&&!P.notesDone)return '<div class="sec"><div class="st">Tasting Notes</div><div class="tags" style="min-height:0"><span class="tag sk">…</span><span class="tag sk">…</span><span class="tag sk">…</span></div></div>';
  if(!d||!d.k||!d.k.length)return '';var n=vtTot(d),s=d.s&&d.s[4]>=10?d.s:null,a=[],w=[],J=function(L){return L.length>1?L.slice(0,-1).join(', ')+' and '+L[L.length-1]:L[0]||''},line='';
  if(s){if(s[1]!=null)a.push(s[1]<2.5?'light-bodied':s[1]<3.6?'medium-bodied':'bold');if(s[3]!=null)a.push(s[3]<2.3?'dry':s[3]<3.2?'off-dry':'sweet');if(s[2]!=null)w.push(s[2]<2.3?'smooth tannins':s[2]<3.4?'medium tannins':'firm tannins');if(s[0]!=null)w.push(s[0]<2.8?'soft acidity':s[0]<3.6?'balanced acidity':'bright acidity');
    if(a.length)line=' They call it '+J(a)+(w.length?', with '+J(w):'')+'.';else if(w.length)line=' They note '+J(w)+'.'}
  return '<div class="sec"><div class="st">Tasting Notes</div><div class="tags" style="min-height:0">'+d.k.slice(0,8).map(function(k){return '<span class="tag">'+esc(k[0])+'</span>'}).join('')+'</div><div class="pn">What Vivino drinkers mention most ('+n.toLocaleString()+' mentions, all vintages).'+line+'</div></div>'}
function fullCard(id,p){var P=S.p2||{},W=P.write,h='',t=p.t||idFull(id,CACHE),R=P.rules||rulesFor(id,p,null);
  h+='<div class="summary">'+(W&&W.summary?esc(W.summary):P.done?'':'<span class="wait">Writing your card…</span>')+'</div>';
  var cv=P.comm&&P.comm.found?P.comm.rating:P.savedComm,cbox;
  if(cv!=null)cbox=box('Community rating',Math.round(cv*20),(P.comm&&P.comm.votes?Number(P.comm.votes).toLocaleString()+' ratings|':'')+'via Wine-Searcher');
  else if(P.comm&&P.comm.running)cbox='<div class="box"><div class="bl">Community rating</div><div class="srch"><span class="dot"></span>Checking Wine-Searcher…</div><div class="bs">'+(P.comm.secs?P.comm.secs+'s so far':'usually under a minute')+'</div></div>';
  else cbox=box('Community rating',null);
  h+='<div class="sec"><div class="st">Ratings</div><div class="row">'+cbox+critBox(P.crit)+'</div>'+critDetail(P)+'</div>';
  if(t.flavor){h+='<div class="sec"><div class="st">Flavor</div><div class="fl">'+AX.map(function(k){var v=Number(t.flavor[k]||0);return '<div class="flr"><span>'+AXL[k]+'</span><span class="flb"><i style="width:'+(v*20)+'%"></i></span><span class="flv">'+v+'</span></div>'}).join('')+'</div><div class="pn">'+(t.known===false?'Estimated from the style; this bottle wasn’t recognized.':'Typical profile, 0–5. Peat and smoke are scored separately.')+'</div></div>'}
  else h+='<div class="sec"><div class="st">Flavor</div><div class="su">'+(P.profDone?'No flavor profile found':'<span class="wait">Looking up its flavor…</span>')+'</div></div>';
  var sv=R.serve,rk=R.rocks;h+='<div class="sec"><div class="st">How to Drink It</div><div class="row">'+'<div class="box"><div class="bl">Serve</div><div class="bv sm">'+esc(sv.how)+'</div><div class="bs">'+esc(sv.glass)+'</div></div>'+'<div class="box"><div class="bl">Ice</div><div class="bv sm" style="color:'+rk.c+'">'+rk.icon+' '+esc(rk.label)+'</div><div class="bs">Best within '+rk.best+' min'+(rk.unk?' · ABV not known':'')+'</div></div></div><div class="adv">'+esc(sv.why+' '+rk.why)+(W&&W.drink_advice?' '+esc(W.drink_advice):'')+'</div></div>';
  var pr=W&&W.pairings&&W.pairings.length?W.pairings:null;
  h+='<div class="sec"><div class="st">Generalized Food Pairings</div><div class="tags">'+(pr?pr.map(function(x){return '<span class="tag">'+esc(x)+'</span>'}).join(''):P.done?'<span class="tag sk">None suggested</span>':'<span class="tag sk">…</span><span class="tag sk">…</span><span class="tag sk">…</span>')+'</div><div class="pn">General ideas from the flavor profile, not personalized to your diet.</div></div>';
  var O=R.occasions;h+='<div class="sec"><div class="st">Occasion Fit</div><div class="ol">'+OCC_KEYS.map(function(k,i){return {k:k,i:i,o:O[k]}}).sort(function(a,b){return b.o.score-a.o.score||a.i-b.i}).map(function(x){return '<div class="orow"><span class="os" style="color:'+occColor(x.o.score)+'">'+x.o.score+'</span><span class="ot"><b>'+x.k+'</b>'+esc(x.o.reason)+'</span></div>'}).join('')+'</div></div>';
  var sm=R.smoker,last=(SMOKE||[]).filter(function(s){return s.wkey===P.key}).slice(-1)[0];
  h+='<div class="sec"><div class="st">Smoker</div><div class="adv"><b>'+esc(sm.verdict)+'</b>'+(sm.wood?' · '+sm.wood+(sm.seconds?', '+sm.seconds:''):'')+'. '+esc(sm.why)+(last?'<br><span class="muted">Last session: '+esc(last.wood||'')+(last.seconds?', '+last.seconds+' s':'')+(last.rating_after!=null?', rated '+Number(last.rating_after).toFixed(1):'')+(last.result?' ('+esc(last.result)+')':'')+'</span>':'')+'</div><button class="act" style="margin-top:8px" onclick="smokeForm()">💨 Log a smoker session</button><div class="fixf" id="smkf" style="display:none"></div></div>';
  var sim=similar(id,null);
  h+='<div class="sec"><div class="st">Similar Whiskeys You’ve Tried</div>'+(sim.length?sim.map(function(x){var e=x.e,nm=norm(e.wine_name).indexOf(norm(e.winery))===0?e.wine_name:e.winery+' '+e.wine_name;return '<div class="si"><span>'+esc(nm)+(e.vintage?' '+e.vintage+' yr':'')+'</span><span class="sr" style="color:'+scoreColor(e.your_rating)+'">'+e.your_rating.toFixed(1)+'</span></div>'}).join(''):'<div class="su">'+(t.flavor?'No close matches in your log yet':'Needs a flavor profile')+'</div>')+'</div>';
  h+=tnSec(id,W,P);
  return h}
// ---- Smoker sessions (saved to the database) ----
var SMOKE=[];function pullSmoke(){fetch('/api/smoker',{cache:'no-store'}).then(function(r){return r.json()}).then(function(j){SMOKE=j&&j.list||[]}).catch(function(){})}
setTimeout(pullSmoke,800);
function smokeForm(){var f=document.getElementById('smkf');if(!f)return;if(f.style.display!=='none'){f.style.display='none';return}var id=identity(),p=predict(id,CACHE),sm=(S.p2&&S.p2.rules||rulesFor(id,p,null)).smoker,mr=myRate(id),st=Math.round((mr?mr.rating:p.score)*10)/10;
  f.innerHTML='<label>Wood<select id="sm_w">'+['Cherry','Apple','Hickory','Oak','Maple','Other'].map(function(w){return '<option>'+w+'</option>'}).join('')+'</select></label><label>Seconds under the cloche<input id="sm_s" type="number" inputmode="numeric" value="'+(sm.seconds&&sm.seconds.indexOf('20')===0?25:15)+'"></label><label>Rating with smoke: <b id="sm_v">'+st.toFixed(1)+'</b><input id="sm_r" type="range" min="1" max="5" step="0.1" value="'+st+'" oninput="document.getElementById(\'sm_v\').textContent=Number(this.value).toFixed(1)"></label><label>Notes<input id="sm_n" type="text" placeholder="Optional"></label><button class="act" onclick="smokeSave()">Save session</button>';f.style.display='block'}
function smokeSave(){var id=identity(),p=predict(id,CACHE),mr=myRate(id),before=mr?mr.rating:null,after=Number(document.getElementById('sm_r').value),res=before==null?null:after-before>=0.2?'better':before-after>=0.2?'worse':'same';
  var b={wkey:S.p2.key,wood:document.getElementById('sm_w').value,seconds:Number(document.getElementById('sm_s').value)||null,rating_before:before,rating_after:after,result:res,notes:document.getElementById('sm_n').value.trim()||null};
  fetch('/api/smoker',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)}).then(function(r){return r.json()}).then(function(){SMOKE.push(b);redrawFull()}).catch(function(){alert('Couldn’t save the session. Try again.')})}
// ---- Smoker sessions list (home link) ----
var RESTO=0;
function showSmoker(){sideOpen();var nm=function(k){var e=(CACHE||[]).find(function(z){return (z.wkey||wlKey(z))===k});return e?(norm(e.wine_name).indexOf(norm(e.winery))===0?e.wine_name:e.winery+' '+e.wine_name)+(e.vintage?' '+e.vintage+' yr':''):k};
  var L=(SMOKE||[]).slice().reverse(),h='<button class="back" onclick="sideBack()">← Back</button><div class="card"><div class="st">Smoker sessions</div>';
  if(!L.length)h+='<div class="su">No sessions yet. Open any whiskey’s card and tap “Log a smoker session”.</div>';
  L.forEach(function(s){var d=s.rating_after!=null&&s.rating_before!=null?s.rating_after-s.rating_before:null;h+='<div class="wli"><span class="wlt"><b>'+esc(nm(s.wkey))+'</b><span class="muted">'+esc([s.wood,s.seconds?s.seconds+' s':null,s.created_at?new Date(String(s.created_at).replace(' ','T')+'Z').toLocaleDateString():null,s.notes].filter(Boolean).join(' · '))+'</span></span>'+(s.rating_after!=null?'<span class="wls" style="color:'+scoreColor(s.rating_after)+'">'+Number(s.rating_after).toFixed(1)+(d!=null&&Math.abs(d)>=0.05?'<small style="font-size:11px;color:'+(d>0?'#4ade80':'#ef4444')+'"> '+(d>0?'+':'')+d.toFixed(1)+'</small>':'')+'</span>':'')+'</div>'});
  document.getElementById('out').innerHTML=h+'</div>';scrollTo(0,0)}
function critics(id,P,draw){if(!id.winery){P.crit={none:'Needs a brand'};return}
  var ck='crit|'+P.key,c=null;try{c=JSON.parse(localStorage.getItem(ck)||'null')}catch(e){}
  if(c&&c.v&&Date.now()-c.t<30*864e5){P.crit=c.v;if(c.v.avg)logCrit(P.key,c.v.avg);return}
  function save(o){try{localStorage.setItem(ck,JSON.stringify(o))}catch(e){}}
  function done(v){P.crit=v;save({t:Date.now(),v:v});critPush(ck,v);if(v.avg)logCrit(P.key,v.avg);draw()}
  var t0=c&&c.run&&Date.now()-c.t<20*60000?c.t:Date.now();P.crit={loading:true,secs:Math.round((Date.now()-t0)/1000)};
  function poll(run,wait){setTimeout(function(){if(!S||S.p2!==P)return;fetch('/critics?run='+run,{method:'POST'}).then(function(r){return r.json()}).then(function(x){
      if(x.status==='running'){if(Date.now()-t0<9*60000){P.crit={loading:true,secs:Math.round((Date.now()-t0)/1000)};draw();poll(run,6000)}else{P.crit={none:'Still searching, reopen this whiskey later'};draw()}return}
      if(x.status==='failed'||x.error){try{localStorage.removeItem(ck)}catch(e){}P.crit={none:'Critic lookup failed'};draw();return}
      if(!x.found||!x.critics||!x.critics.length||sim(x.name||'',id.winery+' '+id.wine_name)<0.4){done({none:'No critic scores found'});return}
      var avg=Math.round(x.critics.reduce(function(a,b){return a+b.s},0)/x.critics.length);
      done({avg:avg,list:x.critics,url:x.url||'',src:x.critics.map(function(c){return c.a.replace('Wine Spectator','WS').replace('Wine Advocate','WA').replace('James Suckling','JS').replace('Wine Enthusiast','WE')+' '+c.s}).join(' / ')})
    }).catch(function(){if(Date.now()-t0<9*60000)poll(run,6000)})},wait)}
  if(c&&c.run&&Date.now()-c.t<20*60000){poll(c.run,0);return}
  fetch('/critics?name='+encodeURIComponent((id.winery+' '+(norm(id.wine_name)===norm(id.winery)?'':id.wine_name)+(id.vintage?' '+id.vintage+' year':'')).replace(/\s+/g,' ').trim()),{method:'POST'}).then(function(r){return r.json()}).then(function(j){
    if(j.error==='no_token'){P.crit={none:'Critic lookup not set up'};draw();return}
    if(!j.run){P.crit={none:'Critic lookup failed'};draw();return}
    save({t:t0,run:j.run});poll(j.run,6000)
  }).catch(function(){P.crit={none:'Critic lookup failed'};draw()})}
function pass2(id,p){var key=norm(id.winery)+'|'+norm(id.wine_name)+'|'+(id.vintage||'');photoLink(id,key);if(S.p2&&S.p2.key===key)return;
  var P=S.p2={key:key},t=p.t||idFull(id,CACHE);
  var same=CACHE.find(function(z){return sameBottleW(t,z)&&z.community_rating});if(same)P.savedComm=Number(same.community_rating);
  function draw(){if(!S||S.p2!==P)return;var el=document.getElementById('full');if(el)setFull(el,fullCard(id,predict(id,CACHE)));var oe=document.getElementById('opsb');if(oe)oe.innerHTML=opsHtml(id,predict(id,CACHE));logPred(id,predict(id,CACHE))}
  P.rules=rulesFor(id,p,null);
  // flavor profile for bottles not in your log (the score updates when it arrives)
  var prof=t.flavor?Promise.resolve(null):fetch('/api/profile',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({items:[{brand:id.winery,name:id.wine_name,age:id.vintage||null,distillery:t.distillery||null,text:[id.grapeHint,id.region].filter(Boolean).join(' ')}]})}).then(function(r){return r.json()}).then(function(j){var it=j&&j.items&&j.items[0];if(it){FLAV[flavKey(id)]=it}P.profDone=true;if(S&&S.p2===P){var y=scrollY;render();scrollTo(0,y)}return it}).catch(function(){P.profDone=true;draw();return null});
  critics(id,P,draw);
  if(P.savedComm==null)commLookup(id,P,draw);
  prof.then(function(){var q=predict(id,CACHE),tt=q.t||t;P.rules=rulesFor(id,q,null);draw();
    var body={winery:id.winery,wine_name:id.wine_name,vintage:id.vintage,region:tt.region||id.region,country:tt.country,variety:tt.style,abv:tt.abv,flavor:tt.flavor,score:q.score.toFixed(1)};
    return fetch('/write',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}).then(function(r){return r.json()})})
  .then(function(w){if(w&&!w.error){P.write=w;if(w.pairings&&P.rules)P.rules.pairings=w.pairings}else P.writeErr=true;P.done=true;draw()}).catch(function(){P.writeErr=true;P.done=true;draw()})}
// community score from Wine-Searcher users (Apify; started once per bottle, then polled; remembered for 30 days)
function commLookup(id,P,draw){var ck='comm|'+P.key,c=null;try{c=JSON.parse(localStorage.getItem(ck)||'null')}catch(e){}
  if(c&&c.v&&Date.now()-c.t<30*864e5){P.comm=c.v;return}
  var name=(id.winery+' '+(norm(id.wine_name)===norm(id.winery)?'':id.wine_name)+(id.vintage?' '+id.vintage+' year':'')).replace(/\s+/g,' ').trim(),t0=Date.now();
  function save(o){try{localStorage.setItem(ck,JSON.stringify(o))}catch(e){}}
  function poll(run){setTimeout(function(){if(!S||S.p2!==P)return;fetch('/api/community?run='+encodeURIComponent(run)+'&k='+encodeURIComponent(P.key)+'&name='+encodeURIComponent(name),{method:'POST'}).then(function(r){return r.json()}).then(function(x){
      if(x.status==='running'){if(Date.now()-t0<4*60000){P.comm={running:true,secs:x.secs};draw();poll(run)}else{P.comm={found:false};draw()}return}
      P.comm=x.found?x:{found:false};save({t:Date.now(),v:P.comm});if(x.found){var e=CACHE.find(function(z){return norm(z.winery)+'|'+norm(z.wine_name)+'|'+(z.vintage||'')===P.key});if(e)e.community_rating=x.rating}draw()}).catch(function(){P.comm={found:false};draw()})},5000)}
  fetch('/api/community?name='+encodeURIComponent(name),{method:'POST'}).then(function(r){return r.json()}).then(function(j){if(!j.run){P.comm={found:false,off:j.error==='no_token'};draw();return}P.comm={running:true,secs:0};draw();poll(j.run)}).catch(function(){P.comm={found:false};draw()})}
function setV(y){y=Number(y);if(y>0&&y<100){S.vintage=y;render()}}
function setP(i){S.pick=i;S.userPicked=true;render()}
var LIMO=false;
function myRates(){return lsGet('myrate',[])}
function toggleRate(){var f=document.getElementById('ratef');if(f)f.style.display=f.style.display==='none'?'block':'none'}
function applyMyRates(){if(!CACHE)return;CACHE=CACHE.filter(function(e){return !e._local});
  CACHE.forEach(function(e){if('_orig' in e){e.your_rating=e._orig;delete e._orig}});
  myRates().forEach(function(r){var m=CACHE.filter(function(e){return norm(e.winery)+'|'+norm(e.wine_name)+'|'+(e.vintage||'')===r.k})[0];
    if(m){m._orig=m.your_rating==null?null:m.your_rating;m.your_rating=r.rating}
    else CACHE.push({winery:r.winery,wine_name:r.wine_name,vintage:r.vintage,country:r.country,region:r.region,regional_wine_style:r.style,wine_type:r.wine_type,your_rating:r.rating,community_rating:null,your_notes:r.note,scan_date:new Date(r.at).toISOString().slice(0,10),_local:true})});
  IDX=buildIndex(CACHE)}
function fixForm(){var r=S.read,id=identity();function f(l,k,v,m){return '<label>'+l+'<input id="fx_'+k+'" value="'+esc(v==null?'':String(v))+'"'+(m?' inputmode="numeric"':'')+'></label>'}
  var h='<div class="fxh">Type what the label really says, then re-match.</div>'+f('Producer','w',id.winery&&id.winery!=='Unknown producer'?id.winery:r.winery)+f('Wine','n',id.wine_name&&id.wine_name!=='Unknown whiskey'?id.wine_name:r.wine_name)+f('Vintage (blank if none)','v',S.vintage,1);
  h+='<button class="fxgo" onclick="applyFix()">Re-match</button>';
  if(S.matches&&S.matches.length){h+='<div class="fxh" style="margin-top:12px">Or pick from your list:</div><div class="alt">'+S.matches.slice(0,5).map(function(m,i){return '<button class="'+(i===S.pick?'on':'')+'" onclick="setP('+i+')"><span>'+esc(m.winery)+' — '+esc(m.wine_name)+'</span><span class="s">'+m.score+'</span></button>'}).join('')+'<button class="'+(S.pick<0?'on':'')+'" onclick="setP(-1)"><span>None of these (new whiskey)</span><span></span></button></div>'}
  return h}
// ---- Winer database sync (D1). Phone keeps unsaved changes until the database confirms them. ----
function api(path,body){return fetch('/api/'+path+'',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body||{})}).then(function(r){return r.json()}).catch(function(){return {}})}
function rowFor(k){var m=null;(CACHE||[]).forEach(function(e){if(!e._local&&(e.wkey||norm(e.winery)+'|'+norm(e.wine_name)+'|'+(e.vintage||''))===k&&(!m||(e.id||0)>(m.id||0)))m=e});return m}
function myRate(id){var k=wlKey(id),l=myRates().filter(function(r){return r.k===k})[0];if(l)return l;var e=rowFor(k);
  if(!e)return null;var orig='_orig' in e?e._orig:e.your_rating;if(orig==null||orig==='')return null;return {k:k,rating:Number(orig),note:e.your_notes||'',at:e.rated_at?Date.parse(e.rated_at):null}}
function rateForm(id,p){var m=myRate(id),v=m?m.rating:Math.max(1,Math.min(5,Math.round(p.score*10)/10));
  return (m&&m.at?'<div class="pn" style="text-align:center;margin-bottom:4px">Rated '+fmtD(m.at)+'</div>':'')+'<div class="rv"><b id="rvv">'+v.toFixed(1)+'</b> / 5</div><input type="range" id="rsl" min="1" max="5" step="0.1" value="'+v+'" oninput="document.getElementById(&quot;rvv&quot;).textContent=Number(this.value).toFixed(1)"><div class="rtk"><span>1</span><span>2</span><span>3</span><span>4</span><span>5</span></div><textarea id="rnote" placeholder="Notes (optional)">'+esc(m&&m.note||'')+'</textarea><button class="fxgo" onclick="saveRate()">'+(m?'Update rating':'Save rating')+'</button>'+(m?'<button class="fix" style="margin-top:8px" onclick="rmRate()">Remove my rating</button>':'')+'<div class="pn" style="margin-top:8px">Saved to your whiskey log.</div>'}
function saveRate(){var id=identity(),k=wlKey(id),v=Number(document.getElementById('rsl').value),n=(document.getElementById('rnote').value||'').trim(),L=myRates().filter(function(r){return r.k!==k});
  var c=wineCat(id),g=findGrape([id.grapeHint||'',id.wine_name||'',id.style||'']),W=['riesling','chardonnay','sauvignon blanc','pinot grigio','pinot gris','viognier','chenin blanc','gewurztraminer','albarino','gruner veltliner','moscato'];
  L.unshift({k:k,winery:id.winery,wine_name:id.wine_name,vintage:id.vintage||null,region:id.region||'',country:id.country||'',style:id.style||'',wine_type:c||(g&&W.indexOf(g)>=0?'White Wine':'Red Wine'),rating:v,note:n,noteSet:true,at:Date.now()});Object.assign(L[0],drinkExtra(id));
  lsSet('myrate',L);applyMyRates();render();syncAll()}
function rmRate(){var k=wlKey(identity());lsSet('myrate',myRates().filter(function(r){return r.k!==k}));applyMyRates();render();api('unrate',{k:k}).then(function(){reloadAll()})}
function myNote(id){var k=wlKey(id),o=tnotes()[k];if(o)return o;var e=rowFor(k);if(e&&e.your_notes)return {t:e.your_notes,at:e.rated_at?Date.parse(e.rated_at):null};var r=myRates().filter(function(x){return x.k===k})[0];return r&&r.note?{t:r.note,at:r.at}:null}
function tnSec(id,W,P){var mine=myNote(id),ex=W&&W.tasting_note;
  if(S&&S.tnOpen)return '<div class="sec"><div class="st">Your Tasting Note</div><textarea id="tnta" class="tnta" rows="5" placeholder="What did you taste? Fruit, structure, finish…">'+esc(mine?mine.t:'')+'</textarea><div class="tnb"><button class="act" onclick="tnSave()">Save</button><button class="act" onclick="tnCancel()">Cancel</button></div></div>';
  if(mine)return '<div class="sec"><div class="st">Tasting Note</div><div class="tn tnu" onclick="tnEdit()">'+esc(mine.t)+'</div><div class="pn">Your note'+(mine.at?' · '+fmtD(mine.at):'')+' · tap to edit</div></div>';
  if(ex||!P.done)return '<div class="sec"><div class="st">Example Tasting Note</div><div class="tn tnu" onclick="tnEdit()">'+(ex?esc(ex):'<span class="wait">Writing…</span>')+'</div><div class="pn">Tap to write your own</div></div>';
  return '<div class="sec"><div class="st">Tasting Note</div><button class="act" onclick="tnEdit()">＋ Add your tasting note</button></div>'}
function tnSave(){var t=document.getElementById('tnta');if(!S||!t)return;var id=identity(),v=t.value.trim(),o=tnotes(),k=wlKey(id);o[k]={t:v,at:Date.now(),winery:id.winery,wine_name:id.wine_name,vintage:id.vintage||null};try{localStorage.setItem('tnote',JSON.stringify(o))}catch(e){}S.tnOpen=false;redrawFull();syncAll()}
function cxFor(id){var X=cxGet(),k0=norm(id.winery)+'|'+norm(id.wine_name)+'|'+(id.vintage||'');if(X[k0])return {k:k0,o:X[k0]};
  var base=CELLAR0.filter(function(e){return norm(e.winery)+'|'+norm(e.wine_name)===norm(id.winery)+'|'+norm(id.wine_name)&&(!id.vintage||!e.vintage||Number(e.vintage)===Number(id.vintage))});
  if(base.length){var k=cellKey(base[0]);if(X[k])return {k:k,o:X[k]};var locs={},srcs=[];base.forEach(function(e){if(e.locs)Object.keys(e.locs).forEach(function(l){locs[l]=(locs[l]||0)+e.locs[l]});else locs['']=(locs['']||0)+Number(e.cellar_count||1);(e.srcs||[]).forEach(function(s){if(srcs.indexOf(s)<0)srcs.push(s)})});
    var en={};['winery','wine_name','vintage','country','region','regional_wine_style','wine_type','community_rating','community_ratings_count','wine_url','distillery','abv','flavor'].forEach(function(f){en[f]=base[0][f]});return {k:k,o:{entry:en,locs:locs,srcs:srcs,rep:base.map(cellKey)}}}
  var c=wineCat(id),g=findGrape([id.grapeHint||'',id.wine_name||'',id.style||'']),W=['riesling','chardonnay','sauvignon blanc','pinot grigio','pinot gris','viognier','chenin blanc','gewurztraminer','albarino','gruner veltliner','moscato'];
  var o={k:k0,o:{entry:{winery:id.winery,wine_name:id.wine_name,vintage:id.vintage||null,region:id.region||'',country:id.country||'',regional_wine_style:id.style||'',wine_type:c||(g&&W.indexOf(g)>=0?'White Wine':'Red Wine')},locs:{},rep:[]}};Object.assign(o.o.entry,drinkExtra(id),{regional_wine_style:drinkExtra(id).style});return o}
function cxSave(c,act,n,from,to,src){var X=cxGet(),lg={t:Date.now(),act:act,n:n,from:from,to:to,src:src||null};c.o.t=lg.t;c.o.log=(c.o.log||[]).concat([lg]);X[c.k]=c.o;lsSet('cellx',X);
  var L=lsGet('cellog',[]);L.push(Object.assign({s:1,winery:c.o.entry.winery,wine_name:c.o.entry.wine_name,vintage:c.o.entry.vintage||null},lg));lsSet('cellog',L);applyCellar();syncAll()}
function toggleWish(){var id=identity(),p=predict(id,CACHE),k=wlKey(id),L=wl(),i=-1;L.forEach(function(w,j){if(w.k===k)i=j});
  if(i>=0)L.splice(i,1);else L.unshift({k:k,winery:id.winery,wine_name:id.wine_name,vintage:id.vintage||null,region:id.region||'',score:p.score,prev:p.tier===1,price:S.price||null,at:Date.now()});
  lsSet('wish',L);var b=document.getElementById('wbtn');if(b)b.textContent=i>=0?'☆ Wishlist':'★ Wishlist';wishCount();api('wish',i>=0?{remove:k}:{add:L[0]})}
function rmWish(i){var L=wl(),k=L[i]&&L[i].k;L.splice(i,1);lsSet('wish',L);wishCount();showWish();if(k)api('wish',{remove:k})}
function reloadAll(){return Promise.all([fetch('/cache',{cache:'no-store'}).then(function(r){return r.json()}),fetch('/cellar',{cache:'no-store'}).then(function(r){return r.json()})]).then(function(a){
  if(Array.isArray(a[0])&&a[0].length){CACHE=a[0];applyMyRates();var s=document.getElementById('st');if(s&&IDX)s.textContent=IDX.list.length+' whiskeys in your log'}
  if(Array.isArray(a[1])){CELLAR0=a[1];applyCellar()}
  if(S&&!S.tnOpen&&document.getElementById('full')){var y=scrollY;render();scrollTo(0,y)}}).catch(function(){})}
var SYNCING=0;
function syncAll(){if(SYNCING)return;SYNCING=1;var jobs=[];
  myRates().forEach(function(r){jobs.push(api('rate',r).then(function(x){if(x&&x.ok)lsSet('myrate',myRates().filter(function(q){return !(q.k===r.k&&q.at===r.at)}))}))});
  var T=tnotes();Object.keys(T).forEach(function(k){var o=T[k];jobs.push(api('note',Object.assign({k:k},o)).then(function(x){if(x&&x.ok){var U=tnotes();if(U[k]&&U[k].at===o.at){delete U[k];try{localStorage.setItem('tnote',JSON.stringify(U))}catch(e){}}}}))});
  var X=cxGet();Object.keys(X).forEach(function(k){var o=X[k];jobs.push(api('cellar',{k:k,entry:o.entry,locs:o.locs,srcs:o.srcs||[],rep:o.rep||[],log:o.log||[]}).then(function(x){if(x&&x.ok){var Y=cxGet();if(Y[k]&&Y[k].t===o.t){delete Y[k];lsSet('cellx',Y)}}}))});
  var CL=lsGet('cellog',[]),un=CL.filter(function(l){return !l.s});if(un.length)jobs.push(api('clog',{list:un}).then(function(x){if(x&&x.ok){var M=lsGet('cellog',[]);M.forEach(function(l){l.s=1});lsSet('cellog',M)}}));
  Promise.all(jobs).then(function(){SYNCING=0;if(jobs.length)reloadAll()},function(){SYNCING=0})}
function syncWish(){fetch('/api/wish',{cache:'no-store'}).then(function(r){return r.json()}).then(function(s){var L=s.list||[];
  if(!localStorage.getItem('wishsync')){var have={};L.forEach(function(w){have[w.k]=1});wl().forEach(function(w){if(!have[w.k])L.push(w)});api('wish',{list:L});localStorage.setItem('wishsync','1')}
  lsSet('wish',L);wishCount()}).catch(function(){})}
function pullCrit(){fetch('/api/crit',{cache:'no-store'}).then(function(r){return r.json()}).then(function(s){(s.list||[]).forEach(function(x){var ck='crit|'+x.k,c=null;try{c=JSON.parse(localStorage.getItem(ck)||'null')}catch(e){}if(x.v&&(!c||!c.v||(c.t||0)<x.t))try{localStorage.setItem(ck,JSON.stringify({t:x.t,v:x.v}))}catch(e){}})}).catch(function(){})}
function critPush(ck,v){api('crit',{k:ck.replace(/^crit\|/,''),t:Date.now(),v:v})}
function toggleFix(){var el=document.getElementById('fixf');el.style.display=el.style.display==='none'?'block':'none';if(el.style.display==='block')setTimeout(function(){var x=document.getElementById('fx_w');if(x)x.focus()},50)}
function applyFix(){var w=document.getElementById('fx_w').value.trim(),n=document.getElementById('fx_n').value.trim(),y=Number(document.getElementById('fx_v').value.trim())||null;
  if(!w&&!n)return;if(!S.raw0)S.raw0=S.read;var r={winery:w,wine_name:n,vintage:y,region:S.read.region||'',grape:S.read.grape||'',other_text:''};
  var ms=matchLabel(r,IDX),v=verdict(ms);S.read=r;S.matches=ms;S.verdict=v;S.pick=(!ms.length||v==='new'||ms[0].score<0.7||(r.wine_name&&ms[0].name_score<0.45))?-1:0;S.vintage=y&&y>0&&y<100?y:null;S.userPicked=false;S.p2=null;render()}
// ---- Your photos (saved to Winer) ----
var PH={};
function pullPhotos(){fetch('/api/photos',{cache:'no-store'}).then(function(r){return r.json()}).then(function(s){PH=s.map||{}}).catch(function(){})}
function photoLink(id,key){if(!S||S.fromMenu||!S.data||String(S.data).indexOf('data:image')!==0)return;var st=S;
  if(!st.photo){st.photo={k:key};api('photo',{image:st.data,k:key}).then(function(x){if(x&&x.id){st.photo.id=x.id;if(st.photo.k!==key)api('photolink',{id:x.id,k:st.photo.k});PH[st.photo.k]=x.id}});return}
  if(st.photo.k===key)return;var old=st.photo.k;st.photo.k=key;if(PH[old]===st.photo.id)delete PH[old];if(st.photo.id){api('photolink',{id:st.photo.id,k:key});PH[key]=st.photo.id}}
function listImg(id){if(!CACHE||!id)return null;var kk=norm(id.winery)+'|'+norm(id.wine_name),k=kk+'|'+(id.vintage||''),same=null,other=null,mine=null;
  if(PH[k]){LIMO=false;return '/photo?id='+PH[k]}
  Object.keys(PH).forEach(function(x){if(!mine&&x.indexOf(kk+'|')===0)mine=PH[x]});
  CACHE.forEach(function(e){if(!e.wine_image||norm(e.winery)+'|'+norm(e.wine_name)!==kk)return;if(id.vintage&&Number(e.vintage)===Number(id.vintage))same=same||e.wine_image;else other=other||e.wine_image});
  if(same){LIMO=false;return '/img?url='+encodeURIComponent(same)}
  if(mine){LIMO=true;return '/photo?id='+mine}
  LIMO=!!other;return other?'/img?url='+encodeURIComponent(other):null}
// ---- Go deeper (Claude) ----
var DEEP={};
function deepBox(id){var k=wlKey(id),d=DEEP[k];if(d===undefined){DEEP[k]=null;fetch('/api/deep?wk='+encodeURIComponent(k),{cache:'no-store'}).then(function(r){return r.json()}).then(function(x){if(x&&!x.none&&!x.error){DEEP[k]=x;deepRe(k)}}).catch(function(){})}
  return '<div id="deepbox">'+deepHtml(k)+'</div>'}
function deepRe(k){var el=document.getElementById('deepbox');if(el&&S&&wlKey(identity())===k)el.innerHTML=deepHtml(k)}
function deepHtml(k){var d=DEEP[k];if(!d)return '';
  if(d.loading)return '<div class="deep"><div class="st">Deeper look · Claude</div><div class="muted">Claude is researching this bottle… usually 30–90 seconds.</div></div>';
  if(d.error)return '<div class="deep"><div class="st">Deeper look · Claude</div><div class="muted">'+(d.error==='no_key'?'Not switched on yet: add your Anthropic API key in Cloudflare (named ANTHROPIC_API_KEY).':'Something went wrong: '+esc(d.error))+'</div></div>';
  function row(l,v){return v?'<div class="dr"><b>'+l+'</b><span>'+esc(v)+'</span></div>':''}
  var nm=[d.winery,d.wine_name,d.vintage].filter(Boolean).join(' · ');
  var h='<div class="deep"><div class="st">Deeper look · Claude</div>';
  if(d.corrected)h+='<div class="dcx">Claude thinks this is <b>'+esc(nm)+'</b><button class="mini" onclick="deepUse()">Use this whiskey</button></div>';
  h+='<div class="dsum">'+esc(d.summary||'')+'</div>'+row('Producer',d.producer)+row('Vintage',d.vintage_notes)+row('Tasting',d.tasting_note)+row('Critics',(d.critics||[]).map(function(c){return c.source+' '+c.score}).join(' · '))+row('Price',d.price_usd)+row('Drink',d.drinking_window)+row('Pairs with',(d.pairings||[]).join(', '))+row('For you',d.verdict);
  if(d.sources&&d.sources.length)h+='<div class="dsrc">Sources: '+d.sources.slice(0,5).map(function(s){return '<a href="'+esc(safeUrl(s.url))+'" target="_blank" rel="noopener">'+esc(String(s.title).slice(0,40))+'</a>'}).join(' · ')+'</div>';
  return h+'<div class="pn">'+(d.confidence?esc(d.confidence)+' confidence · ':'')+(d.at?fmtD(Date.parse(d.at))+' · ':'')+'<a class="wlink" onclick="goDeep(1)">Ask again</a></div></div>'}
function goDeep(force){if(!S)return;var id=identity(),k=wlKey(id),p=predict(id,CACHE);if(DEEP[k]&&DEEP[k].loading)return;
  var sim0=[];try{sim0=similar(id,p.variety&&GRAPES.indexOf(p.variety)>=0?p.variety:null).slice(0,6).map(function(x){return x.e.winery+' '+x.e.wine_name+(x.e.vintage?' '+x.e.vintage:'')+' = '+x.e.your_rating})}catch(e){}
  var ctx='The Dram Room predicts '+p.score.toFixed(1)+' for them. Similar whiskeys they rated: '+(sim0.join('; ')||'none')+'.';
  DEEP[k]={loading:true};deepRe(k);var el=document.getElementById('deepbox');if(el)el.scrollIntoView({behavior:'smooth',block:'center'});
  api('deep',{k:k,force:!!force,wine:{winery:id.winery,wine_name:id.wine_name,vintage:id.vintage||null,region:id.region||'',grape:(S.read&&S.read.grape)||''},image:S.data&&String(S.data).indexOf('data:image')===0?S.data:null,ctx:ctx}).then(function(x){DEEP[k]=x&&(x.winery||x.error)?x:{error:'No answer'};deepRe(k)})}
function deepUse(){var d=DEEP[wlKey(identity())];if(!d)return;var f=function(i,v){var e=document.getElementById(i);if(e)e.value=v==null?'':v};f('fx_w',d.winery);f('fx_n',d.wine_name);f('fx_v',d.vintage);applyFix();var k2=wlKey(identity());DEEP[k2]=Object.assign({},d,{corrected:false});deepRe(k2)}
// ---- Back gesture: the phone's back steps through screens, and closes popups first ----
(function(){
  var NAV=[{}],CUR=0,LASTR='home',PEND=null,RG=null,O={};
  try{history.scrollRestoration='manual'}catch(e){}
  history.replaceState({wn:0},'');
  function pops(){return document.getElementById('imov')||document.getElementById('shov')}
  function closePops(){['imov','shov'].forEach(function(id){var x=document.getElementById(id);if(x)x.remove()})}
  function snap(){var e=NAV[CUR];if(!e||e.pop)return;e.k=LASTR;e.S=S;e.MENU=MENU;e.TP=TP?{d:TP.d,f:TP.f.slice()}:null;e.WL=WL?{q:WL.q,s:WL.s,d:WL.d,y:scrollY,f:WL.f}:null;e.y=scrollY}
  function navGo(){if(NAV[CUR]&&NAV[CUR].pop){closePops();CUR--;history.replaceState({wn:CUR},'')}
    snap();NAV.length=CUR+1;CUR++;NAV[CUR]={};history.pushState({wn:CUR},'');PEND=null}
  function restore(e){PEND=null;PREV=null;var k=e&&e.k||'home';
    if(k==='card'&&e.S){MENU=e.MENU;TP=null;S=e.S;O.render()}
    else if(k==='menu'&&e.MENU){S=null;TP=null;MENU=e.MENU;O.renderMenu()}
    else if(k==='taste'&&e.TP){sideOpen();TP={d:e.TP.d,f:e.TP.f.slice()};O.renderTaste()}
    else if(k==='list'&&IDX){if(e.WL)WL={q:e.WL.q,s:e.WL.s,d:e.WL.d,y:e.WL.y,f:e.WL.f};O.showList(1)}
    else if(k==='cellar'){O.showCellar()}
    else if(k==='wish'){O.showWish()}
    else if(k==='ach'){O.showAch()}
    else{O.goHome();k='home'}
    PREV=null;LASTR=k;RG={S:S,MENU:MENU,TP:TP};var y=e&&e.y||0;setTimeout(function(){scrollTo(0,y)},0)}
  addEventListener('popstate',function(ev){var t=ev.state&&typeof ev.state.wn==='number'?ev.state.wn:0;if(t>=NAV.length)t=NAV.length-1;if(t===CUR)return;
    var from=CUR,leftPop=NAV[from]&&NAV[from].pop;if(!leftPop)snap();CUR=t;closePops();
    if(leftPop&&t===from-1)return;
    if(t===0)return restore({k:'home'});
    var j=t;while(j>0&&NAV[j].pop)j--;restore(NAV[j])});
  new MutationObserver(function(){var open=!!pops(),e=NAV[CUR];
    if(open&&!(e&&e.pop)){snap();NAV.length=CUR+1;CUR++;NAV[CUR]={pop:1};history.pushState({wn:CUR},'')}
    else if(!open&&e&&e.pop&&!e.closing){e.closing=1;history.back()}}).observe(document.body,{childList:true});
  function back(fb){if(CUR>0)history.back();else fb()}
  // Screen changes that add a step
  [['showList','list'],['showCellar','cellar'],['showWish','wish'],['showTaste','taste'],['showAch','ach'],['openItem'],['openCellar'],['openListWine'],['openScanWine'],['tPick'],['tCrumb']].forEach(function(x){
    var n=x[0],v=x[1],f=window[n];if(typeof f!=='function')return;O[n]=f;
    window[n]=function(){if(!(v&&LASTR===v))navGo();var r=f.apply(this,arguments);if(v)LASTR=v;return r}});
  // Keep track of what's on screen; drop a slow result if you've already gone back
  [['render','card'],['renderMenu','menu'],['renderTaste','taste']].forEach(function(x){var n=x[0],f=window[n];O[n]=f;
    window[n]=function(){if(PEND!=null&&PEND!==CUR){PEND=null;if(RG){S=RG.S;MENU=RG.MENU;TP=RG.TP}return}PEND=null;var r=f.apply(this,arguments);LASTR=x[1];return r}});
  O.goHome=window.goHome;window.goHome=function(){if(CUR>0)history.go(-CUR);else{O.goHome();LASTR='home'}};
  var sb=window.sideBack;window.sideBack=function(){back(function(){LASTR='home';sb()})};
  var bm=window.backToMenu;window.backToMenu=function(){back(bm)};
  window.backList=function(){back(function(){window.showList(1)})};
  window.backCellar=function(){back(function(){window.showCellar()})};
  // Snaps and typed lookups add a step right away, while the wine is being read
  function asyncNav(){navGo();LASTR='loading';PEND=CUR;RG={S:S,MENU:MENU,TP:TP}}
  ['z','m','f'].forEach(function(id){var el=document.getElementById(id);if(!el||!el.onchange)return;var f=el.onchange;
    el.onchange=function(e){var fl=e&&e.target&&e.target.files;if(fl&&fl[0]&&!(MENU&&MENU.adding))asyncNav();return f.apply(this,arguments)}});
  var tg=window.typedGo;window.typedGo=function(){var q=document.getElementById('tq');if(q&&q.value.trim())asyncNav();return tg.apply(this,arguments)};
})();
</script></body></html>
`;