// Nine Fields shared contributions API. Stores members, instruction proposals, local AIs, and test results
// in the separate "nine_fields" database. It never touches the SIZES database.
const http = require("http");
const { Pool } = require("pg");
const { studyProposalRules } = require("./study-rules");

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
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > (limit || 20000)) { reject(new Error("too large")); req.destroy(); } else chunks.push(c); });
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
    pool.query("select id, member_id, member_name, instruction_id, text, rule_key, rule_value, created_at, ignored, ignored_reason from proposals order by id asc limit 1000"),
    pool.query("select member_id, member_name, ai_name, watches, harm_view, priorities, flag_style, sensitivity, share, updated_at from ais order by updated_at asc limit 500"),
    pool.query("select id, member_name, summary, created_at from tests order by id desc limit 20"),
  ]);
  const active = [], ignoredProposals = [];
  p.rows.forEach((proposal) => {
    const studied = studyProposalRules(proposal);
    if (proposal.ignored) {
      ignoredProposals.push(proposal);
    } else if (studied && !studied.harmful && !studied.rules.length) {
      // Preserve legacy records, including ones submitted by an older open page.
      ignoredProposals.push(Object.assign({}, proposal, { ignored: true, ignored_reason: "This sentence does not state a rule for Nine Fields. It is kept as history and does not change shared rules." }));
    } else active.push(proposal);
  });
  return { members: m.rows, proposals: active, ignoredProposals: ignoredProposals, ais: a.rows, tests: t.rows };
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

function requestOnce(u, options) {
  const o = options || {};
  const maxBytes = o.maxBytes || MAX_BYTES;
  return new Promise((resolve, reject) => {
    const lib = u.protocol === "https:" ? httpsLib : httpLib;
    const req = lib.request(u, {
      method: o.method || "GET",
      headers: Object.assign({ "User-Agent": "NineFieldsStudyReader/1.0", Accept: "text/html,text/plain;q=0.9" }, o.headers || {}),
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
        if (size > maxBytes) { req.destroy(); reject(Object.assign(new Error("That page is larger than the reader's safe limit of " + Math.round(maxBytes / 1000000) + " MB. Try a specific article or upload a smaller page. Nothing was changed."), { status: 413 })); }
        else chunks.push(c);
      });
      res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
    const deadline = o.totalMs ? setTimeout(() => {
      reject(Object.assign(new Error("That page took too long to download. Nothing was changed."), { status: 504 }));
      req.destroy();
    }, o.totalMs) : null;
    if (deadline) req.on("close", () => clearTimeout(deadline));
    req.on("timeout", () => { req.destroy(); reject(Object.assign(new Error("That page took too long to answer."), { status: 504 })); });
    req.on("error", reject);
    req.end(o.body || undefined);
  });
}

function decodeEntities(s) {
  return s.replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;/gi, "'").replace(/&#(\d+);/g, (_, n) => {
    const c = Number(n); return c > 31 && c < 65536 ? String.fromCharCode(c) : " ";
  });
}

const PAGE_MAX_BYTES = 15 * 1024 * 1024;
const TEXT_MAX_CHARS = 2000000;

function stripBlocks(html, tag) {
  // ASCII case folding keeps indexes identical to the original string.
  const fold = html.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  let out = [], pos = 0;
  const open = "<" + tag, close = "</" + tag;
  while (pos < html.length) {
    const i = fold.indexOf(open, pos);
    if (i < 0) { out.push(html.slice(pos)); break; }
    const next = fold[i + open.length] || "";
    if (next && !/[\s/>]/.test(next)) { out.push(html.slice(pos, i + open.length)); pos = i + open.length; continue; }
    out.push(html.slice(pos, i), " ");
    const end = fold.indexOf(close, i + open.length);
    if (end < 0) break;
    const gt = fold.indexOf(">", end + close.length);
    if (gt < 0) break;
    pos = gt + 1;
  }
  return out.join("");
}

function textPage(text, title, url, extra) {
  const cleanText = String(text || "").replace(/\r/g, "").replace(/[ \t\f\v]+/g, " ").replace(/ *\n */g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  if (cleanText.length > TEXT_MAX_CHARS) throw Object.assign(new Error("This page contains more than 2 million characters of readable text, which is above the reader's safe limit. Try a specific article or section. Nothing was changed."), { status: 413 });
  const flat = cleanText.replace(/\s+/g, " ").trim();
  const t = String(title || "").slice(0, 180);
  let summary = ((t ? t + ". " : "") + flat.slice(0, 700)).replace(/\s+/g, " ").trim().slice(0, 900);
  if (!summary) summary = "The page was read, but it had no readable text.";
  return Object.assign({ title: t, summary, excerpt: cleanText, source: url, full: true, characters: cleanText.length }, extra || {});
}

function wikipediaArticle(u) {
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (u.port || !/^[a-z][a-z0-9-]*(?:\.m)?\.wikipedia\.org$/.test(host)) return null;
  const lang = host.split(".")[0];
  if (lang === "www" || lang === "m") return null;
  let title = "";
  try {
    if (u.pathname.startsWith("/wiki/")) title = decodeURIComponent(u.pathname.slice(6));
    else if (u.pathname === "/w/index.php" && u.searchParams.get("title")) {
      if (u.searchParams.has("oldid") || u.searchParams.has("diff")) return null;
      title = u.searchParams.get("title");
    }
  } catch { return null; }
  if (!title) return null;
  return { apiHost: lang + ".wikipedia.org", title: title.replace(/_/g, " ") };
}

async function readWikipedia(u, article) {
  const api = new URL("https://" + article.apiHost + "/w/api.php");
  api.search = new URLSearchParams({
    action: "query", prop: "extracts", explaintext: "1", exsectionformat: "plain",
    redirects: "1", format: "json", formatversion: "2", titles: article.title
  }).toString();
  try {
    await assertPublicUrl(api.toString());
    const res = await requestOnce(api, {
      maxBytes: PAGE_MAX_BYTES, totalMs: 25000,
      headers: { Accept: "application/json", "User-Agent": "NineFieldsStudyReader/1.0 (https://nine-fields-world.onrender.com)" }
    });
    if (res.status === 200) {
      const j = JSON.parse(res.body);
      const pages = j && j.query && Array.isArray(j.query.pages) ? j.query.pages : [];
      const p = pages[0];
      if (p && (p.missing || p.invalid)) throw Object.assign(new Error("Wikipedia does not have that article. Check the link. Nothing was changed."), { status: 404, final: true });
      if (p && typeof p.extract === "string" && p.extract.trim()) {
        try { return textPage(p.extract, p.title, u.toString(), { reader: "Wikipedia public API" }); }
        catch (e) { if (e.status === 413) e.final = true; throw e; }
      }
    }
  } catch (e) {
    if (e.final) throw e;
    // Fall back to the full public HTML page, using the same public-address checks.
  }
  return null;
}

function summarizeHtml(html, url, options) {
  const o = options || {};
  if (o.plain) return textPage(html, "", url);
  const head = html.slice(0, 200000);
  const titleMatch = head.match(/<title\b[^>]{0,1000}>([\s\S]{0,2000}?)<\/title>/i);
  let content = html;
  for (const tag of ["head", "script", "style", "noscript", "svg", "template"]) content = stripBlocks(content, tag);
  if (o.full) {
    const wiki = /<div\b[^>]{0,1000}\bid=["']mw-content-text["'][^>]{0,1000}>/i.exec(content);
    if (wiki) {
      content = content.slice(wiki.index + wiki[0].length);
      const footer = content.search(/<footer\b/i);
      if (footer > 0) content = content.slice(0, footer);
    } else {
      const mainStart = content.search(/<main\b/i);
      const mainEnd = content.toLowerCase().lastIndexOf("</main>");
      if (mainStart >= 0 && mainEnd > mainStart) {
        const candidate = content.slice(mainStart, mainEnd);
        if (candidate.length > 200) content = candidate;
      } else {
        for (const tag of ["nav", "footer"]) content = stripBlocks(content, tag);
      }
    }
  }
  content = content.replace(/<\/?(?:p|div|br|li|h[1-6]|section|article|tr|ul|ol|blockquote|dd|dt)\b[^<>]{0,1000}>/gi, "\n").replace(/<[^<>]+>/g, " ");
  const text = decodeEntities(content);
  const title = titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, " ").trim().slice(0, 180) : "";
  if (o.full) return textPage(text, title, url);
  const flat = text.replace(/\s+/g, " ").trim();
  let summary = ((title ? title + ". " : "") + flat.slice(0, 700)).replace(/\s+/g, " ").trim().slice(0, 900);
  if (!summary) summary = "The page was read, but it had no readable text.";
  return { title, summary, excerpt: flat.slice(0, 6000), source: url };
}

// X (x.com / twitter.com) pages only serve a "JavaScript is not available" notice to a plain fetch.
// For an X address the member names, read the post or profile from fixed public reader endpoints
// built from the validated username and status id. Nothing else from the member's URL is forwarded.
const X_HOSTS = new Set(["x.com", "www.x.com", "mobile.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com"]);
const X_READERS = new Set(["api.fxtwitter.com", "publish.twitter.com"]);
const X_RESERVED = new Set(["home","explore","search","notifications","messages","i","settings","login","logout","signup","compose","intent","share","hashtag","tos","privacy","about","jobs","download","account","oauth","sessions","help","rules","lists","communities","premium","bookmarks","grok","following","followers","verified","topics","live","spaces"]);
const X_TABS = new Set(["with_replies","media","likes","highlights","articles","photo","header_photo"]);
const X_UNREADABLE = "X did not provide the page text. X only shows its pages to a browser that runs JavaScript, and this address is not a specific public post. Give your AI a link to a specific public post, such as https://x.com/name/status/123. Nothing was changed.";

function isXHost(hostname) {
  return X_HOSTS.has(String(hostname || "").toLowerCase().replace(/\.$/, ""));
}

function parseXUrl(u) {
  let parts;
  try { parts = u.pathname.split("/").filter(Boolean).map((p) => decodeURIComponent(p)); } catch { return { kind: "none" }; }
  const at = parts.findIndex((p) => p === "status" || p === "statuses");
  if (at >= 0 && parts[at + 1] && /^\d{1,25}$/.test(parts[at + 1])) {
    let user = at > 0 ? parts[at - 1] : "";
    if (!/^[A-Za-z0-9_]{1,15}$/.test(user) || user.toLowerCase() === "i" || user.toLowerCase() === "web") user = "";
    return { kind: "status", id: parts[at + 1], user };
  }
  if (parts.length >= 1 && parts.length <= 2 && /^[A-Za-z0-9_]{1,15}$/.test(parts[0]) && !X_RESERVED.has(parts[0].toLowerCase())) {
    if (parts.length === 1 || X_TABS.has(parts[1].toLowerCase())) return { kind: "profile", user: parts[0] };
  }
  return { kind: "none" };
}

async function fetchReaderJson(url) {
  let current = await assertPublicUrl(url);
  if (!X_READERS.has(current.hostname.toLowerCase())) return null;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let res;
    try { res = await requestOnce(current); } catch (e) { if (e && e.status === 400) throw e; return null; }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.location;
      if (!loc || hop === MAX_REDIRECTS) return null;
      current = await assertPublicUrl(new URL(loc, current).toString());
      if (!X_READERS.has(current.hostname.toLowerCase())) return null;
      continue;
    }
    if (res.status < 200 || res.status >= 300) return null;
    if (!/json/i.test(String(res.headers["content-type"] || ""))) return null;
    try { return JSON.parse(res.body); } catch { return null; }
  }
  return null;
}

function xText(s) {
  return decodeEntities(String(s == null ? "" : s).replace(/<br\s*\/?>/gi, " ").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
}
function isJsNotice(s) {
  return /javascript is not available|javascript is disabled in this browser/i.test(String(s || ""));
}
function whoLabel(name, handle) {
  if (name && handle && name.toLowerCase() !== handle.toLowerCase()) return name + " (@" + handle + ")";
  if (handle) return "@" + handle;
  return name || "an X user";
}

function fxStatus(j) {
  const t = j && j.tweet;
  if (!t || typeof t.text !== "string") return null;
  const text = xText(t.text);
  if (!text || isJsNotice(text)) return null;
  const a = t.author || {};
  const media = t.media || {};
  const hasVideo = Array.isArray(media.videos) && media.videos.length > 0;
  return { text, name: xText(a.name), handle: xText(a.screen_name), hasVideo };
}
function oembedStatus(j) {
  if (!j || typeof j.html !== "string") return null;
  const m = j.html.match(/<p\b[^>]*>([\s\S]*?)<\/p>/i);
  if (!m) return null;
  const text = xText(m[1]);
  if (!text || isJsNotice(text) || /^posts by /i.test(text)) return null;
  const name = xText(j.author_name);
  const hm = String(j.author_url || "").match(/(?:x|twitter)\.com\/([A-Za-z0-9_]{1,15})/i);
  return { text, name, handle: hm ? hm[1] : "" };
}

async function readXPage(u, requested) {
  const target = parseXUrl(u);
  const source = requested || u.toString();
  if (target.kind === "status") {
    const fxPath = "https://api.fxtwitter.com/" + (target.user || "i") + "/status/" + target.id;
    let post = fxStatus(await fetchReaderJson(fxPath));
    let via = "api.fxtwitter.com";
    if (!post) {
      const canon = "https://x.com/" + (target.user || "i") + "/status/" + target.id;
      post = oembedStatus(await fetchReaderJson("https://publish.twitter.com/oembed?omit_script=1&url=" + encodeURIComponent(canon)));
      via = "publish.twitter.com";
    }
    if (!post) throw Object.assign(new Error("X did not provide the page text for that post. It may be deleted, protected, or unavailable. Give your AI a link to a specific public post. Nothing was changed."), { status: 400 });
    const who = whoLabel(post.name, post.handle);
    const body = post.text.slice(0, 6000);
    const videoNote = post.hasVideo ? " This post includes a video. X did not provide captions for it, so the AI read the post text only and did not try to understand the video from its pictures." : "";
    return { title: "Post by " + who + " on X", summary: ("Post by " + who + " on X: " + body + videoNote).slice(0, 1200), excerpt: body, source, requested: source, reader: via, hasVideo: !!post.hasVideo };
  }
  if (target.kind === "profile") {
    const j = await fetchReaderJson("https://api.fxtwitter.com/" + target.user);
    const p = j && j.user;
    if (p && typeof p === "object") {
      const name = xText(p.name), handle = xText(p.screen_name) || target.user, desc = xText(p.description);
      if (!isJsNotice(desc) && (name || desc)) {
        const who = whoLabel(name, handle);
        const body = desc ? "Profile of " + who + " on X. " + desc : "Profile of " + who + " on X. This profile has no public description.";
        return { title: "Profile of " + who + " on X", summary: body.slice(0, 900), excerpt: body.slice(0, 6000), source, requested: source, reader: "api.fxtwitter.com" };
      }
    }
    throw Object.assign(new Error("X did not provide the page text for that profile. It may be protected or unavailable. Give your AI a link to a specific public post, such as https://x.com/name/status/123. Nothing was changed."), { status: 400 });
  }
  throw Object.assign(new Error(X_UNREADABLE), { status: 400 });
}


// ---------- Video study ----------
// Reads only text that a public video publishes: title, description, and captions when they are
// publicly available. The video itself is never downloaded, stored, or republished.
const VIDEO_HOSTS = new Set(["youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "www.youtu.be", "youtube-nocookie.com", "www.youtube-nocookie.com", "vimeo.com", "www.vimeo.com", "player.vimeo.com"]);
const VIDEO_FILE = /\.(mp4|webm|mov|m4v|ogv|avi|mkv)$/i;
const NO_VIDEO_TEXT = "This video has no readable text. It has no public title, description, or captions that the AI can read, and the AI does not try to understand a video from its pictures or sound alone. Nothing was changed.";

function isVideoUrl(u) {
  const h = u.hostname.toLowerCase().replace(/\.$/, "");
  if (VIDEO_HOSTS.has(h)) return true;
  return VIDEO_FILE.test(u.pathname);
}

function youtubeId(u) {
  const h = u.hostname.toLowerCase();
  let id = "";
  if (h === "youtu.be" || h === "www.youtu.be") id = u.pathname.split("/").filter(Boolean)[0] || "";
  else {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts[0] === "watch" || parts.length === 0) id = u.searchParams.get("v") || "";
    else if (["shorts", "embed", "live", "v"].includes(parts[0])) id = parts[1] || "";
  }
  return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : "";
}

function vimeoId(u) {
  const parts = u.pathname.split("/").filter(Boolean);
  return parts.find((p) => /^\d{5,12}$/.test(p)) || "";
}

async function fixedFetch(url, options) {
  const u = await assertPublicUrl(url);
  try { return await requestOnce(u, options); } catch (e) { return { status: 0, headers: {}, body: "", error: e }; }
}

function captionTextFromXml(xml) {
  if (!xml || /<html/i.test(xml.slice(0, 300))) return "";
  const parts = [];
  const re = /<(text|p)\b[^>]*>([\s\S]*?)<\/\1>/gi;
  let m;
  while ((m = re.exec(xml)) && parts.length < 4000) {
    const t = decodeEntities(decodeEntities(m[2].replace(/<[^>]+>/g, " "))).replace(/\s+/g, " ").trim();
    if (t) parts.push(t);
  }
  return parts.join(" ").replace(/\s+/g, " ").trim();
}

async function youtubeCaptions(player) {
  const list = player && player.captions && player.captions.playerCaptionsTracklistRenderer;
  const tracks = list && Array.isArray(list.captionTracks) ? list.captionTracks : [];
  if (!tracks.length) return { text: "", note: "This video has no public captions." };
  const pick = tracks.find((t) => t.languageCode === "en" && t.kind !== "asr") || tracks.find((t) => t.languageCode === "en") || tracks.find((t) => String(t.languageCode || "").startsWith("en")) || tracks[0];
  let cap;
  try { cap = new URL(String(pick.baseUrl || "")); } catch { return { text: "", note: "Captions were listed but could not be read." }; }
  if (cap.protocol !== "https:" || !/(^|\.)youtube\.com$/.test(cap.hostname) || cap.pathname !== "/api/timedtext") return { text: "", note: "Captions were listed but could not be read." };
  const res = await fixedFetch(cap.toString(), { headers: { "User-Agent": "Mozilla/5.0", Accept: "*/*" } });
  const text = res.status === 200 ? captionTextFromXml(res.body) : "";
  if (!text) return { text: "", note: "This video lists captions, but YouTube did not provide the caption text to the reader." };
  const lang = clean(pick.languageCode, 12);
  return { text, note: "Captions (" + lang + (pick.kind === "asr" ? ", automatic" : "") + ") were read." };
}

function youtubeFromWatchPage(html) {
  if (!html) return null;
  const i = html.indexOf("ytInitialPlayerResponse");
  const scope = i >= 0 ? html.slice(i, i + 1500000) : html;
  const readJsonString = (src, key) => {
    const k = src.indexOf('"' + key + '":"');
    if (k < 0) return null;
    let j = k + key.length + 4;
    let out = "";
    while (j < src.length) {
      const ch = src[j];
      if (ch === "\\") {
        const n = src[j + 1];
        if (n === "n") out += "\n";
        else if (n === "u") { out += String.fromCharCode(parseInt(src.slice(j + 2, j + 6), 16) || 32); j += 4; }
        else out += n;
        j += 2;
        continue;
      }
      if (ch === '"') break;
      out += ch;
      j++;
    }
    return out;
  };
  let desc = "";
  const ad = scope.indexOf('"attributedDescription":{"content":"');
  if (ad >= 0) desc = readJsonString(scope.slice(ad), "content") || "";
  if (!desc) desc = readJsonString(scope, "shortDescription") || "";
  const title = readJsonString(scope, "title") || "";
  if (!desc && !title) return null;
  return { title, shortDescription: desc, author: "", fromWatchPage: true };
}

async function readYouTube(u, source) {
  const id = youtubeId(u);
  if (!id) throw Object.assign(new Error("That YouTube address is not a link to a specific video. Give your AI a link to one video, such as https://www.youtube.com/watch?v= followed by the video id. Nothing was changed."), { status: 400 });
  const payload = JSON.stringify({ context: { client: { clientName: "ANDROID", clientVersion: "20.10.38", androidSdkVersion: 30, hl: "en" } }, videoId: id });
  const res = await fixedFetch("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", { method: "POST", body: payload, maxBytes: 4000000, headers: { "Content-Type": "application/json", "User-Agent": "com.google.android.youtube/20.10.38 (Linux; U; Android 11) gzip" } });
  let player = null;
  try { player = JSON.parse(res.body); } catch { player = null; }
  let details = player && player.videoDetails;
  if (!details) {
    // YouTube often refuses the player API from cloud servers ("confirm you're not a bot").
    // The public watch page still includes the published description, so read that text.
    const wp = await fixedFetch("https://www.youtube.com/watch?v=" + id + "&hl=en", { maxBytes: 4000000, headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", "Accept-Language": "en-US,en" } });
    const fromPage = youtubeFromWatchPage(wp.status === 200 ? wp.body : "");
    // The watch page of a missing or private video still loads, so confirm the video exists through public oEmbed.
    const oe = await fixedFetch("https://www.youtube.com/oembed?format=json&url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + id));
    let o = null; try { o = JSON.parse(oe.body); } catch { o = null; }
    if (o && o.title) {
      details = { title: o.title, author: o.author_name || "", shortDescription: fromPage ? fromPage.shortDescription : "" };
      player = null;
    } else if (oe.status === 400 || oe.status === 401 || oe.status === 403 || oe.status === 404) {
      throw Object.assign(new Error("YouTube did not provide this video's text. It may be private, removed, or unavailable. Nothing was changed."), { status: 400 });
    } else if (fromPage && fromPage.shortDescription) {
      details = fromPage;
      player = null;
    }
  }
  if (!details) {
    const oe = await fixedFetch("https://www.youtube.com/oembed?format=json&url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + id));
    let o = null; try { o = JSON.parse(oe.body); } catch { o = null; }
    if (o && o.title) {
      const t = clean(o.title, 300);
      const text = "Video title: " + t + (o.author_name ? ". Channel: " + clean(o.author_name, 120) : "") + ".";
      return { title: "Video: " + t, summary: text + " The description and captions could not be read.", excerpt: text, source, requested: source, kind: "video", captions: false };
    }
    throw Object.assign(new Error("YouTube did not provide this video's text. It may be private, removed, or unavailable. Nothing was changed."), { status: 400 });
  }
  const title = clean(details.title, 300);
  const desc = decodeEntities(String(details.shortDescription || "")).replace(/\s+/g, " ").trim().slice(0, 4000);
  const author = clean(details.author, 120);
  const caps = player ? await youtubeCaptions(player) : { text: "", note: "Captions could not be checked for this video, so the AI read the title and description only." };
  if (!title && !desc && !caps.text) throw Object.assign(new Error(NO_VIDEO_TEXT), { status: 400 });
  const pieces = [];
  if (title) pieces.push("Video title: " + title + ".");
  if (author) pieces.push("Channel: " + author + ".");
  if (desc) pieces.push("Description: " + desc);
  if (caps.text) pieces.push("Captions: " + caps.text.slice(0, 5000));
  const excerpt = pieces.join(" ").slice(0, 9000);
  const summary = (pieces.filter((p) => !p.startsWith("Captions:")).join(" ") + (caps.text ? " Captions: " + caps.text.slice(0, 400) : "") + " " + caps.note).slice(0, 1400);
  return { title: "Video: " + (title || id), summary, excerpt, source, requested: source, kind: "video", captions: !!caps.text, captionNote: caps.note };
}

async function readVimeo(u, source) {
  const id = vimeoId(u);
  if (!id) throw Object.assign(new Error("That Vimeo address is not a link to a specific video. Give your AI a link to one video. Nothing was changed."), { status: 400 });
  const res = await fixedFetch("https://vimeo.com/api/oembed.json?url=" + encodeURIComponent("https://vimeo.com/" + id));
  let o = null; try { o = JSON.parse(res.body); } catch { o = null; }
  if (!o || (!o.title && !o.description)) throw Object.assign(new Error("Vimeo did not provide this video's text. It may be private, removed, or unavailable. Nothing was changed."), { status: 400 });
  const title = clean(o.title, 300);
  const desc = decodeEntities(String(o.description || "").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim().slice(0, 4000);
  const pieces = [];
  if (title) pieces.push("Video title: " + title + ".");
  if (o.author_name) pieces.push("By " + clean(o.author_name, 120) + ".");
  if (desc) pieces.push("Description: " + desc);
  const note = "Vimeo captions are not publicly readable here, so the AI read the title and description only.";
  const text = pieces.join(" ");
  return { title: "Video: " + (title || id), summary: (text + " " + note).slice(0, 1400), excerpt: text.slice(0, 9000), source, requested: source, kind: "video", captions: false, captionNote: note };
}

async function readVideo(u, source) {
  const h = u.hostname.toLowerCase().replace(/\.$/, "");
  if (h.includes("youtube") || h.includes("youtu.be")) return readYouTube(u, source);
  if (h.includes("vimeo")) return readVimeo(u, source);
  throw Object.assign(new Error("This link points straight to a video file. The AI does not download videos, and a video file has no readable title, description, or captions. Give your AI a public video page, such as a YouTube link, or a page with text. Nothing was changed."), { status: 400 });
}

async function readPublicPage(start) {
  let current = await assertPublicUrl(start);
  const started = current.toString();
  if (isXHost(current.hostname)) return readXPage(current, started);
  if (isVideoUrl(current)) return readVideo(current, started);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const article = wikipediaArticle(current);
    if (article) {
      const wiki = await readWikipedia(current, article);
      if (wiki) { wiki.requested = started; return wiki; }
    }
    const res = await requestOnce(current, { maxBytes: PAGE_MAX_BYTES, totalMs: 30000 });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.location;
      if (!loc) throw Object.assign(new Error("That page redirected without a destination."), { status: 400 });
      if (hop === MAX_REDIRECTS) throw Object.assign(new Error("That page redirected too many times."), { status: 400 });
      current = await assertPublicUrl(new URL(loc, current).toString());
      if (isXHost(current.hostname)) return readXPage(current, started);
      if (isVideoUrl(current)) return readVideo(current, started);
      continue;
    }
    if (res.status < 200 || res.status >= 300) throw Object.assign(new Error("That page could not be read (status " + res.status + ")."), { status: 400 });
    const type = String(res.headers["content-type"] || "");
    if (/^(video|audio)\//i.test(type)) throw Object.assign(new Error("This link points straight to a video or audio file. The AI does not download videos, and a video file has no readable title, description, or captions. Give your AI a public video page, such as a YouTube link, or a page with text. Nothing was changed."), { status: 400 });
    if (type && !/text\/html|text\/plain|application\/xhtml/i.test(type)) throw Object.assign(new Error("That address is not a readable public page."), { status: 400 });
    const out = summarizeHtml(res.body, current.toString(), { full: true, plain: /^text\/plain/i.test(type) });
    out.requested = started;
    return out;
  }
  throw Object.assign(new Error("That page redirected too many times."), { status: 400 });
}


// ---------- Accounts ----------
// Free accounts. Passwords are stored only as scrypt hashes. Session tokens are stored only as SHA-256 hashes.
const cryptoLib = require("crypto");
let accountsReady = null;
function ensureAccounts() {
  if (!accountsReady) {
    accountsReady = (async () => {
      await pool.query("select 1 from accounts limit 1");
      await pool.query("select 1 from account_sessions limit 1");
    })().catch((e) => { accountsReady = null; throw e; });
  }
  return accountsReady;
}
function scryptAsync(password, salt) {
  return new Promise((resolve, reject) => cryptoLib.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => err ? reject(err) : resolve(key)));
}
async function hashPassword(password) {
  const salt = cryptoLib.randomBytes(16).toString("hex");
  const key = await scryptAsync(password, salt);
  return "scrypt$" + salt + "$" + key.toString("hex");
}
async function checkPassword(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const key = await scryptAsync(password, parts[1]);
  const want = Buffer.from(parts[2], "hex");
  return want.length === key.length && cryptoLib.timingSafeEqual(want, key);
}
const tokenHash = (t) => cryptoLib.createHash("sha256").update(String(t)).digest("hex");
async function newSession(accountId) {
  const token = cryptoLib.randomBytes(32).toString("base64url");
  await pool.query("delete from account_sessions where expires_at < now()");
  await pool.query("insert into account_sessions (token_hash, account_id, expires_at) values ($1, $2, now() + interval '180 days')", [tokenHash(token), accountId]);
  return token;
}
async function accountForToken(token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{20,100}$/.test(token)) return null;
  const r = await pool.query("select a.id, a.username, a.member_id, a.display_name, a.progress from account_sessions s join accounts a on a.id = s.account_id where s.token_hash = $1 and s.expires_at > now()", [tokenHash(token)]);
  return r.rows[0] || null;
}
function cleanChat(c) {
  if (!c || typeof c !== "object" || Array.isArray(c)) return { turns: [], guidance: [], revision: 0 };
  const kinds = ["adopted", "revised", "refused", "noted"];
  const behaviors = ["listen", "kindness", "privacy", "explain", "fair", "early", "protect", "transparent", "general"];
  const turns = (Array.isArray(c.turns) ? c.turns : []).filter((t) => t && typeof t === "object").slice(-40).map((t) => ({
    id: clean(t.id, 80), user: clean(t.user, 1000), reply: clean(t.reply, 12000), at: clean(t.at, 40),
    decisions: (Array.isArray(t.decisions) ? t.decisions : []).filter((d) => d && typeof d === "object").slice(0, 8).map((d) => ({
      kind: kinds.includes(d.kind) ? d.kind : "noted", text: clean(d.text, 1000), why: clean(d.why, 1200)
    }))
  }));
  const ranges = {
    rotationLen: [5,120], deadlockLimit:[1,30], appealWindow:[3,10], recallWindow:[5,20],
    recallThreshold:[0.05,0.20], agree:[9,9]
  };
  const guidance = (Array.isArray(c.guidance) ? c.guidance : []).filter((g) => g && typeof g === "object").slice(0,30).map((g) => ({
    id: clean(g.id,80), text: clean(g.text,1500), behavior: behaviors.includes(g.behavior) ? g.behavior : "general",
    hadRules: !!g.hadRules,
    rules: (Array.isArray(g.rules) ? g.rules : []).filter((r) => {
      if (!r || !RULE_KEYS.includes(r.key)) return false;
      if (ranges[r.key]) return typeof r.value === "number" && Number.isFinite(r.value) && r.value >= ranges[r.key][0] && r.value <= ranges[r.key][1];
      if (r.key === "deadlockRule") return ["councilone","pause"].includes(r.value);
      return r.value === true;
    }).slice(0,8).map((r) => ({key:r.key,value:r.value}))
  }));
  return { turns, guidance, revision: Number.isInteger(c.revision) && c.revision >= 0 ? c.revision : 0 };
}

function cleanSimulation(s) {
  if (!s || typeof s !== "object" || Array.isArray(s)) return null;
  const out = { manual: {}, changed: {}, seed: Number.isInteger(s.seed) ? s.seed : 9, day: Number.isInteger(s.day) ? Math.max(0, Math.min(s.day, 1000000)) : 0 };
  const numeric = ["participation","alignment","minority","skill","error","blind","rate","s23","sAI","s456","s78","rotationLen","agree","proposalEvery","deadlockLimit","dissent","recallThreshold","recallWindow","appealWindow","vetoStrength","exitStrength","floorStrength"];
  const bools = ["journals","ai","separation","auto","recall","appeal","veto","exit","floor"];
  const choices = { deadlockRule:["councilone","statusquo","pause"], appoint:["lot","councils","volunteer"], appealOrder:["veto-first","exit-first","floor-first"] };
  for (const group of ["manual","changed"]) {
    const src = s[group] && typeof s[group] === "object" ? s[group] : {};
    for (const k of Object.keys(src)) {
      const v = src[k];
      if (numeric.includes(k) && typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 10000) out[group][k] = v;
      else if (bools.includes(k) && typeof v === "boolean") out[group][k] = v;
      else if (Object.prototype.hasOwnProperty.call(choices,k) && choices[k].includes(v)) out[group][k] = v;
    }
  }
  return out;
}

function cleanProgress(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) return {};
  const out = {};
  for (const k of ["contributed", "tested", "sawResult"]) if (typeof p[k] === "boolean") out[k] = p[k];
  if (p.lastTest && typeof p.lastTest === "object") { const s = JSON.stringify(p.lastTest); if (s.length <= 6000) out.lastTest = JSON.parse(s); }
  const simulation = cleanSimulation(p.simulation);
  if (simulation) out.simulation = simulation;
  if (p.lastStudy && typeof p.lastStudy === "object") {
    const s = p.lastStudy;
    out.lastStudy = { url: clean(s.url, 2000), title: clean(s.title, 300), summary: clean(s.summary, 1500), message: clean(s.message, 600), actions: Array.isArray(s.actions) ? s.actions.slice(0, 12).map((a) => clean(a, 600)) : [], at: clean(s.at, 40) };
  }
  if (p.dayComment !== undefined) {
    const c = p.dayComment;
    if (c === null) out.dayComment = null;
    else if (c && typeof c === "object" && !Array.isArray(c)) {
      out.dayComment = {
        aiName: clean(c.aiName, 60), title: clean(c.title, 160), text: clean(c.text, 4000),
        mission: ["join","world","ai","council","study","chat","test",""].includes(c.mission) ? c.mission : "",
        missionText: clean(c.missionText, 500),
        from: Number.isInteger(c.from) ? c.from : 0, to: Number.isInteger(c.to) ? c.to : 0,
        at: clean(c.at, 40)
      };
    }
  }
  if (p.missions && typeof p.missions === "object" && !Array.isArray(p.missions)) {
    out.missions = {};
    for (const k of ["join", "world", "ai", "council", "study", "chat", "test"]) if (p.missions[k] === true) out.missions[k] = true;
  }
  return out;
}
async function accountView(a) {
  const [m, p, ai] = await Promise.all([
    pool.query("select id, name, joined_at from members where id = $1", [a.member_id]),
    pool.query("select id, member_id, member_name, instruction_id, text, rule_key, rule_value, created_at, ignored, ignored_reason from proposals where member_id = $1 or member_id = $2 order by id asc", [a.member_id, a.member_id]),
    pool.query("select member_id, member_name, ai_name, watches, harm_view, priorities, flag_style, sensitivity, share, updated_at from ais where member_id = $1", [a.member_id]),
  ]);
  // Study proposals are written by the member's AI under the member id, so member_id covers them.
  return { username: a.username, member: { id: a.member_id, name: a.display_name }, joined: m.rows[0] || null, proposals: p.rows, ai: ai.rows[0] || null, progress: a.progress || {} };
}
const userOk = (s) => typeof s === "string" && /^[a-z0-9_.-]{3,30}$/.test(s);

const server = http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  const path = (req.url || "").split("?")[0];
  try {
    if (req.method === "GET" && (path === "/" || path === "/healthz")) return send(res, 200, { ok: true, service: "nine-fields-contributions" });
    if (req.method === "GET" && path === "/api/state") return send(res, 200, await state());
    if (req.method !== "POST") return send(res, 404, { error: "not found" });
    if (path === "/api/conversation") {
      // Older open pages fall back to the member's own in-game AI.
      return send(res, 410, { error: "Conversations are generated by the member's own AI inside the game. Reload the page." });
    }
    if (limited(req)) return send(res, 429, { error: "Too many changes in a minute. Try again shortly." });
    const b = await readBody(req, path === "/api/account/chat" ? 1000000 : 20000);


    if (path === "/api/account/signup" || path === "/api/account/login" || path === "/api/account/me" || path === "/api/account/progress" || path === "/api/account/logout") {
      try { await ensureAccounts(); } catch (e) { console.error("accounts table:", e.message); return send(res, 500, { error: "Accounts are not available right now." }); }
      if (path === "/api/account/signup") {
        const username = clean(b.username, 30).toLowerCase();
        const password = typeof b.password === "string" ? b.password : "";
        const displayName = clean(b.displayName, 40);
        if (!userOk(username)) return send(res, 400, { error: "Choose a username of 3 to 30 letters, numbers, dots, dashes, or underscores." });
        if (password.length < 8 || password.length > 200) return send(res, 400, { error: "Choose a password of at least 8 characters." });
        if (!displayName) return send(res, 400, { error: "Enter a display name for the Council of One." });
        const exists = await pool.query("select 1 from accounts where username = $1", [username]);
        if (exists.rows.length) return send(res, 409, { error: "That username is already taken. Log in instead, or choose another username." });
        let memberId = idOk(b.memberId) ? b.memberId : null;
        if (memberId) { const owned = await pool.query("select 1 from accounts where member_id = $1", [memberId]); if (owned.rows.length) memberId = null; }
        if (!memberId) memberId = "a" + cryptoLib.randomBytes(12).toString("hex");
        const id = "acct_" + cryptoLib.randomBytes(10).toString("hex");
        const passHash = await hashPassword(password);
        try {
          await pool.query("insert into accounts (id, username, pass_hash, member_id, display_name) values ($1, $2, $3, $4, $5)", [id, username, passHash, memberId, displayName]);
        } catch (e) { return send(res, 409, { error: "That username is already taken. Log in instead, or choose another username." }); }
        await pool.query("insert into members (id, name) values ($1, $2) on conflict (id) do update set name = excluded.name", [memberId, displayName]);
        const token = await newSession(id);
        const view = await accountView({ username, member_id: memberId, display_name: displayName, progress: {} });
        return send(res, 200, Object.assign({ token, state: await state() }, view));
      }
      if (path === "/api/account/login") {
        const username = clean(b.username, 30).toLowerCase();
        const password = typeof b.password === "string" ? b.password : "";
        const r = await pool.query("select id, username, pass_hash, member_id, display_name, progress from accounts where username = $1", [username]);
        const a = r.rows[0];
        const ok = a ? await checkPassword(password, a.pass_hash) : (await hashPassword(password), false);
        if (!ok) return send(res, 401, { error: "That username and password do not match an account." });
        await pool.query("insert into members (id, name) values ($1, $2) on conflict (id) do nothing", [a.member_id, a.display_name]);
        const token = await newSession(a.id);
        return send(res, 200, Object.assign({ token, state: await state() }, await accountView(a)));
      }
      if (path === "/api/account/logout") {
        if (typeof b.token === "string" && b.token) await pool.query("delete from account_sessions where token_hash = $1", [tokenHash(b.token)]);
        return send(res, 200, { ok: true });
      }
      const a = await accountForToken(b.token);
      if (!a) return send(res, 401, { error: "Your login has ended. Log in again to load your saved progress." });
      if (path === "/api/account/progress") {
        const incoming = cleanProgress(b.progress);
        if (incoming.missions) incoming.missions = Object.assign({}, (a.progress && a.progress.missions) || {}, incoming.missions);
        const merged = Object.assign({}, a.progress || {}, incoming);
        const displayName = clean(b.displayName, 40);
        await pool.query("update accounts set progress = coalesce(progress, '{}'::jsonb)::jsonb || $1::jsonb, display_name = coalesce(nullif($2, ''), display_name), updated_at = now() where id = $3", [JSON.stringify(incoming), displayName, a.id]);
        if (displayName) {
          await pool.query("update members set name = $1 where id = $2", [displayName, a.member_id]);
          a.display_name = displayName;
        }
        a.progress = merged;
        return send(res, 200, Object.assign({ ok: true }, await accountView(a)));
      }
      return send(res, 200, Object.assign({ state: await state() }, await accountView(a)));
    }

    if (path === "/api/account/chat") {
      try { await ensureAccounts(); } catch (e) { return send(res, 500, { error: "Accounts are not available right now." }); }
      const a = await accountForToken(b.token);
      if (!a) return send(res, 401, { error: "Your login has ended. Log in again to load your saved progress." });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const row = await client.query("select progress from accounts where id = $1 for update", [a.id]);
        const progress = (row.rows[0] && row.rows[0].progress) || {};
        const current = cleanChat(progress.chat);
        let next;
        if (b.importLocal === true) {
          const imported = cleanChat(b.chat);
          next = cleanChat({
            turns: current.turns.concat(imported.turns.filter((t) => !current.turns.some((x) => x.id === t.id))),
            guidance: current.guidance.concat(imported.guidance.filter((g) => !current.guidance.some((x) => x.id === g.id))),
            revision: current.revision + 1
          });
        } else {
          if (b.revision !== current.revision) {
            await client.query("ROLLBACK");
            return send(res, 409, { error: "This conversation changed in another window. Reload the page to get the latest conversation", conflict: true });
          }
          if (!b.chat || typeof b.chat !== "object" || !Array.isArray(b.chat.turns) || !Array.isArray(b.chat.guidance)) {
            await client.query("ROLLBACK");
            return send(res, 400, { error: "The conversation could not be read." });
          }
          next = cleanChat(Object.assign({}, b.chat, { revision: current.revision + 1 }));
        }
        await client.query("update accounts set progress = jsonb_set(coalesce(progress, '{}'::jsonb)::jsonb, '{chat}', $1::jsonb, true), updated_at = now() where id = $2", [JSON.stringify(next), a.id]);
        await client.query("COMMIT");
        return send(res, 200, { ok: true, chat: next });
      } catch (e) {
        try { await client.query("ROLLBACK"); } catch (_) {}
        throw e;
      } finally {
        client.release();
      }
    }

    if (path === "/api/study") {
      const url = clean(b.url, 2000);
      if (!url) return send(res, 400, { error: "Enter a public web address." });
      try {
        const page = await readPublicPage(url);
        return send(res, 200, page);
      } catch (e) {
        return send(res, Number.isInteger(e.status) && e.status >= 400 && e.status <= 599 ? e.status : 400, { error: e.code ? "That page could not be downloaded. Check the address or try again. Nothing was changed." : (e.message || "That page could not be read.") });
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
      const studied = studyProposalRules({ text: text, instruction_id: instructionId });
      const isStudy = b.fromStudy === true || (b.fromStudy !== false && / \(AI of /.test(memberName));
      if (isStudy && (!studied || (!studied.harmful && !studied.rules.length))) {
        return send(res, 422, { error: "This sentence does not state a rule the game understands. Nothing was changed." });
      }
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
