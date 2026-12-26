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
