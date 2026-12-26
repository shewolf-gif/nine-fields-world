// Nine Fields shared contributions API. Stores members, instruction proposals, local AIs, and test results
// in the separate "nine_fields" database. It never touches the SIZES database.
const http = require("http");
const { Pool } = require("pg");

const PORT = process.env.PORT || 10000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false }, max: 4 });

const ALLOWED = [/^https:\/\/nine-fields-world\.onrender\.com$/, /^http:\/\/localhost(:\d+)?$/, /^http:\/\/127\.0\.0\.1(:\d+)?$/, /^null$/];
const VECTORS = ["hiding","favors","capture","surveillance","selective","diversion","suppression","dueprocess","emergency","novel"];
const FLAGS = ["careful", "balanced", "sensitive"];
const RULE_KEYS = ["rotationLen","agree","deadlockLimit","deadlockRule","recallThreshold","recallWindow","appealWindow","veto","exit","ai","recall","appeal","separation"];

function cors(req, res) {
  const o = req.headers.origin || "";
  if (ALLOWED.some((r) => r.test(o))) res.setHeader("Access-Control-Allow-Origin", o);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}
function send(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > 20000) { reject(new Error("too large")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); } catch (e) { reject(e); } });
    req.on("error", reject);
  });
}
const clean = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim().slice(0, n);
const idOk = (s) => typeof s === "string" && /^[a-zA-Z0-9_-]{6,64}$/.test(s);

// simple per-IP write limit
const hits = new Map();
function limited(req) {
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter((t) => now - t < 60000);
  arr.push(now); hits.set(ip, arr);
  if (hits.size > 5000) hits.clear();
  return arr.length > 40;
}

async function state() {
  const [m, p, a, t] = await Promise.all([
    pool.query("select id, name, joined_at from members order by joined_at asc limit 500"),
    pool.query("select id, member_id, member_name, instruction_id, text, rule_key, rule_value, created_at from proposals order by id asc limit 1000"),
    pool.query("select member_id, member_name, ai_name, watches, harm_view, priorities, flag_style, sensitivity, share, updated_at from ais order by updated_at asc limit 500"),
    pool.query("select id, member_name, summary, created_at from tests order by id desc limit 20"),
  ]);
  return { members: m.rows, proposals: p.rows, ais: a.rows, tests: t.rows };
}


const dns = require("dns").promises;
const net = require("net");
const httpLib = require("http");
const httpsLib = require("https");

const MAX_BYTES = 500000;
const MAX_REDIRECTS = 3;
const FETCH_MS = 8000;

function ipBlocked(ip) {
  if (!ip) return true;
  if (net.isIP(ip) === 6) {
    const s = ip.toLowerCase();
    if (s === "::" || s === "::1") return true;
    if (s.startsWith("fc") || s.startsWith("fd")) return true;
    if (/^fe[89ab]/.test(s)) return true;
    if (s.startsWith("::ffff:")) return ipBlocked(s.slice(7));
    return false;
  }
  if (net.isIP(ip) !== 4) return true;
  const p = ip.split(".").map(Number);
  if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
  if (p[0] === 169 && p[1] === 254) return true;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  if (p[0] === 192 && p[1] === 168) return true;
  if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
  if (p[0] === 192 && p[1] === 0 && p[2] === 0) return true;
  if (p[0] === 198 && (p[1] === 18 || p[1] === 19)) return true;
  if (p[0] >= 224) return true;
  return false;
}

function hostBlocked(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h === "metadata" || h === "metadata.google.internal" || h.endsWith(".metadata.google.internal")) return true;
  if (h === "instance-data") return true;
  return false;
}

async function assertPublicUrl(raw) {
  let u;
  try { u = new URL(String(raw || "")); } catch { throw Object.assign(new Error("Enter a full public web address, starting with https:// or http://."), { status: 400 }); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw Object.assign(new Error("Only http and https addresses can be read."), { status: 400 });
  if (u.username || u.password) throw Object.assign(new Error("Addresses with a login in them are not read."), { status: 400 });
  if (hostBlocked(u.hostname)) throw Object.assign(new Error("That address is not a public page, so it was refused."), { status: 400 });
  const literal = u.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(literal)) {
    if (ipBlocked(literal)) throw Object.assign(new Error("That address is not a public page, so it was refused."), { status: 400 });
    return u;
  }
  let addrs;
  try { addrs = await dns.lookup(u.hostname, { all: true }); } catch { throw Object.assign(new Error("That address could not be found."), { status: 400 }); }
  if (!addrs.length || addrs.some((a) => ipBlocked(a.address))) throw Object.assign(new Error("That address is not a public page, so it was refused."), { status: 400 });
  return u;
}

function requestOnce(u) {
  return new Promise((resolve, reject) => {
    const lib = u.protocol === "https:" ? httpsLib : httpLib;
    const req = lib.request(u, {
      method: "GET",
      headers: { "User-Agent": "NineFieldsStudyReader/1.0", Accept: "text/html,text/plain;q=0.9" },
      timeout: FETCH_MS,
      lookup(hostname, opts, cb) {
        dns.lookup(hostname, { all: true }).then((addrs) => {
          if (!addrs.length || addrs.some((a) => ipBlocked(a.address))) return cb(Object.assign(new Error("That address is not a public page, so it was refused."), { status: 400 }));
          const pick = addrs[0];
          if (opts && opts.all) cb(null, addrs);
          else cb(null, pick.address, pick.family);
        }).catch(cb);
      },
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (c) => {
        size += c.length;
        if (size > MAX_BYTES) { req.destroy(); reject(Object.assign(new Error("That page is too large to summarize."), { status: 413 })); }
        else chunks.push(c);
      });
      res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
    req.on("timeout", () => { req.destroy(); reject(Object.assign(new Error("That page took too long to answer."), { status: 504 })); });
    req.on("error", reject);
    req.end();
  });
}

function decodeEntities(s) {
  return s.replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;/gi, "'").replace(/&#(\d+);/g, (_, n) => {
    const c = Number(n); return c > 31 && c < 65536 ? String.fromCharCode(c) : " ";
  });
}

function summarizeHtml(html, url) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const descMatch = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) || html.match(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  let text = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<[^>]+>/g, " ");
  text = decodeEntities(text).replace(/\s+/g, " ").trim();
  const title = titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, " ").trim().slice(0, 180) : "";
  const desc = descMatch ? decodeEntities(descMatch[1]).replace(/\s+/g, " ").trim().slice(0, 300) : "";
  let summary = "";
  if (title) summary += title + ". ";
  if (desc && desc !== title) summary += desc + " ";
  summary += text.slice(0, 700);
  summary = summary.replace(/\s+/g, " ").trim().slice(0, 900);
  if (!summary) summary = "The page was read, but it had no readable text.";
  return { title, summary, excerpt: text.slice(0, 6000), source: url };
}

async function readPublicPage(start) {
  let current = await assertPublicUrl(start);
  const started = current.toString();
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await requestOnce(current);
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.location;
      if (!loc) throw Object.assign(new Error("That page redirected without a destination."), { status: 400 });
      if (hop === MAX_REDIRECTS) throw Object.assign(new Error("That page redirected too many times."), { status: 400 });
      current = await assertPublicUrl(new URL(loc, current).toString());
      continue;
    }
    if (res.status < 200 || res.status >= 300) throw Object.assign(new Error("That page could not be read (status " + res.status + ")."), { status: 400 });
    const type = String(res.headers["content-type"] || "");
    if (type && !/text\/html|text\/plain|application\/xhtml/i.test(type)) throw Object.assign(new Error("That address is not a readable public page."), { status: 400 });
    const out = summarizeHtml(res.body, current.toString());
    out.requested = started;
    return out;
  }
  throw Object.assign(new Error("That page redirected too many times."), { status: 400 });
}

const server = http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  const path = (req.url || "").split("?")[0];
  try {
    if (req.method === "GET" && (path === "/" || path === "/healthz")) return send(res, 200, { ok: true, service: "nine-fields-contributions" });
    if (req.method === "GET" && path === "/api/state") return send(res, 200, await state());
    if (req.method !== "POST") return send(res, 404, { error: "not found" });
    if (limited(req)) return send(res, 429, { error: "Too many changes in a minute. Try again shortly." });
    const b = await readBody(req);


    if (path === "/api/study") {
      const url = clean(b.url, 2000);
      if (!url) return send(res, 400, { error: "Enter a public web address." });
      try {
        const page = await readPublicPage(url);
        return send(res, 200, page);
      } catch (e) {
        return send(res, e.status || 400, { error: e.message || "That page could not be read." });
      }
    }

    if (path === "/api/join") {
      const id = b.id, name = clean(b.name, 40);
      if (!idOk(id) || !name) return send(res, 400, { error: "A display name is required." });
      await pool.query("insert into members (id, name) values ($1, $2) on conflict (id) do update set name = excluded.name", [id, name]);
      return send(res, 200, await state());
    }
    if (path === "/api/proposals") {
      const memberId = b.memberId, memberName = clean(b.memberName, 40);
      const instructionId = clean(b.instructionId, 40), text = clean(b.text, 1200);
      if (!idOk(memberId) || !memberName || !/^[a-z0-9_-]{1,40}$/.test(instructionId) || !text) return send(res, 400, { error: "Missing proposal fields." });
      let ruleKey = b.ruleKey == null ? null : clean(b.ruleKey, 40);
      let ruleValue = b.ruleValue == null ? null : clean(b.ruleValue, 40);
      if (ruleKey && !RULE_KEYS.includes(ruleKey)) { ruleKey = null; ruleValue = null; }
      await pool.query("insert into members (id, name) values ($1, $2) on conflict (id) do nothing", [memberId, memberName]);
      await pool.query("insert into proposals (member_id, member_name, instruction_id, text, rule_key, rule_value) values ($1,$2,$3,$4,$5,$6)", [memberId, memberName, instructionId, text, ruleKey, ruleValue]);
      return send(res, 200, await state());
    }
    if (path === "/api/ais") {
      const memberId = b.memberId, memberName = clean(b.memberName, 40), aiName = clean(b.aiName, 60);
      if (!idOk(memberId) || !memberName || !aiName) return send(res, 400, { error: "Give your AI a name." });
      const watches = Array.isArray(b.watches) ? [...new Set(b.watches.filter((w) => VECTORS.includes(w)))] : [];
      const flag = FLAGS.includes(b.flagStyle) ? b.flagStyle : "balanced";
      let sens = Math.round(Number(b.sensitivity)); if (!Number.isFinite(sens)) sens = 60; sens = Math.max(0, Math.min(100, sens));
      await pool.query("insert into members (id, name) values ($1, $2) on conflict (id) do nothing", [memberId, memberName]);
      await pool.query(
        "insert into ais (member_id, member_name, ai_name, watches, harm_view, priorities, flag_style, sensitivity, share, updated_at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,now()) " +
        "on conflict (member_id) do update set member_name=excluded.member_name, ai_name=excluded.ai_name, watches=excluded.watches, harm_view=excluded.harm_view, priorities=excluded.priorities, flag_style=excluded.flag_style, sensitivity=excluded.sensitivity, share=excluded.share, updated_at=now()",
        [memberId, memberName, aiName, watches, clean(b.harmView, 800), clean(b.priorities, 400), flag, sens, b.share !== false]);
      return send(res, 200, await state());
    }
    if (path === "/api/tests") {
      const memberName = clean(b.memberName, 40) || "Visitor";
      const s = b.summary && typeof b.summary === "object" ? b.summary : {};
      const summary = JSON.stringify(s).slice(0, 4000);
      await pool.query("insert into tests (member_name, summary) values ($1, $2::jsonb)", [memberName, summary]);
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: "not found" });
  } catch (e) {
    console.error(e.message);
    return send(res, 500, { error: "The shared record could not be updated." });
  }
});
server.listen(PORT, () => console.log("nine-fields contributions listening on " + PORT));
