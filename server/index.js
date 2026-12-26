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
        if (size > maxBytes) { req.destroy(); reject(Object.assign(new Error("That page is too large to summarize."), { status: 413 })); }
        else chunks.push(c);
      });
      res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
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

async function readYouTube(u, source) {
  const id = youtubeId(u);
  if (!id) throw Object.assign(new Error("That YouTube address is not a link to a specific video. Give your AI a link to one video, such as https://www.youtube.com/watch?v= followed by the video id. Nothing was changed."), { status: 400 });
  const payload = JSON.stringify({ context: { client: { clientName: "ANDROID", clientVersion: "20.10.38", androidSdkVersion: 30, hl: "en" } }, videoId: id });
  const probe = [];
  {
    const clients = [
      { clientName: "IOS", clientVersion: "20.10.4", deviceModel: "iPhone16,2", hl: "en" },
      { clientName: "WEB_EMBEDDED_PLAYER", clientVersion: "1.20241201.01.00", hl: "en" },
      { clientName: "TVHTML5", clientVersion: "7.20241201.00.00", hl: "en" },
      { clientName: "MWEB", clientVersion: "2.20241201.01.00", hl: "en" },
      { clientName: "ANDROID_VR", clientVersion: "1.60.19", hl: "en" },
      { clientName: "WEB", clientVersion: "2.20241201.00.00", hl: "en" }
    ];
    for (const c of clients) {
      const pr = await fixedFetch("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", { method: "POST", body: JSON.stringify({ context: { client: c }, videoId: id }), maxBytes: 4000000, headers: { "Content-Type": "application/json" } });
      let pj = null; try { pj = JSON.parse(pr.body); } catch {}
      probe.push({ c: c.clientName, status: pr.status, play: pj && pj.playabilityStatus && pj.playabilityStatus.status, reason: pj && pj.playabilityStatus && pj.playabilityStatus.reason, details: !!(pj && pj.videoDetails), desc: pj && pj.videoDetails ? String(pj.videoDetails.shortDescription || "").slice(0, 80) : "", caps: !!(pj && pj.captions) });
    }
    const wp = await fixedFetch("https://www.youtube.com/watch?v=" + id + "&hl=en", { headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", "Accept-Language": "en-US,en" }, maxBytes: 4000000 });
    {
      const pi = wp.body.indexOf("ytInitialPlayerResponse");
      const around = pi >= 0 ? wp.body.slice(pi, pi + 300) : "";
      const tm = wp.body.match(/<meta name="title" content="([^"]*)"/) || wp.body.match(/<title>([^<]*)<\/title>/);
      const dm = wp.body.match(/<meta name="description" content="([^"]*)"/);
      const og = wp.body.match(/<meta property="og:description" content="([^"]*)"/);
      const sd = wp.body.indexOf("attributedDescription");
      probe.push({ c: "watchdetail", around, title: tm && tm[1], desc: dm && dm[1], og: og && og[1], attributed: sd >= 0 ? wp.body.slice(sd, sd + 200) : null, play: (wp.body.match(/"status":"([A-Z_]+)"/) || [])[1] });
    }
    probe.push({ c: "watchpage", status: wp.status, len: wp.body.length, hasPlayer: wp.body.includes("ytInitialPlayerResponse"), hasDesc: wp.body.includes("shortDescription"), captionTracks: wp.body.includes("captionTracks") });
  }
  const res = await fixedFetch("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", { method: "POST", body: payload, maxBytes: 4000000, headers: { "Content-Type": "application/json", "User-Agent": "com.google.android.youtube/20.10.38 (Linux; U; Android 11) gzip" } });
  let player = null;
  try { player = JSON.parse(res.body); } catch { player = null; }
  const details = player && player.videoDetails;
  if (!details) {
    const oe = await fixedFetch("https://www.youtube.com/oembed?format=json&url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + id));
    let o = null; try { o = JSON.parse(oe.body); } catch { o = null; }
    if (o && o.title) {
      const t = clean(o.title, 300);
      const text = "Video title: " + t + (o.author_name ? ". Channel: " + clean(o.author_name, 120) : "") + ".";
      return { title: "Video: " + t, summary: text + " The description and captions could not be read.", excerpt: text, source, requested: source, kind: "video", captions: false, debug: { probe: probe, status: res.status, err: res.error ? String(res.error.message) : null, len: res.body.length, head: res.body.slice(0, 200), play: (function(){ try { var j = JSON.parse(res.body); return { status: j.playabilityStatus && j.playabilityStatus.status, reason: j.playabilityStatus && j.playabilityStatus.reason, keys: Object.keys(j) }; } catch (e) { return String(e.message); } })(), tail: res.body.slice(-600) } };
    }
    throw Object.assign(new Error("YouTube did not provide this video's text. It may be private, removed, or unavailable. Nothing was changed."), { status: 400 });
  }
  const title = clean(details.title, 300);
  const desc = decodeEntities(String(details.shortDescription || "")).replace(/\s+/g, " ").trim().slice(0, 4000);
  const author = clean(details.author, 120);
  const caps = await youtubeCaptions(player);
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
    const res = await requestOnce(current);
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
    const out = summarizeHtml(res.body, current.toString());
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
      await pool.query("create table if not exists accounts (id text primary key, username text unique not null, pass_hash text not null, member_id text unique not null, display_name text not null, progress jsonb not null default '{}'::jsonb, created_at timestamptz not null default now(), updated_at timestamptz not null default now())");
      await pool.query("create table if not exists account_sessions (token_hash text primary key, account_id text not null references accounts(id) on delete cascade, created_at timestamptz not null default now(), expires_at timestamptz not null)");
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
function cleanProgress(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) return {};
  const out = {};
  for (const k of ["contributed", "tested", "sawResult"]) if (typeof p[k] === "boolean") out[k] = p[k];
  if (p.lastTest && typeof p.lastTest === "object") { const s = JSON.stringify(p.lastTest); if (s.length <= 6000) out.lastTest = JSON.parse(s); }
  if (p.lastStudy && typeof p.lastStudy === "object") {
    const s = p.lastStudy;
    out.lastStudy = { url: clean(s.url, 2000), title: clean(s.title, 300), summary: clean(s.summary, 1500), message: clean(s.message, 600), actions: Array.isArray(s.actions) ? s.actions.slice(0, 12).map((a) => clean(a, 600)) : [], at: clean(s.at, 40) };
  }
  return out;
}
async function accountView(a) {
  const [m, p, ai] = await Promise.all([
    pool.query("select id, name, joined_at from members where id = $1", [a.member_id]),
    pool.query("select id, member_id, member_name, instruction_id, text, rule_key, rule_value, created_at from proposals where member_id = $1 or member_id = $2 order by id asc", [a.member_id, a.member_id]),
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
    if (limited(req)) return send(res, 429, { error: "Too many changes in a minute. Try again shortly." });
    const b = await readBody(req);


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
        const merged = Object.assign({}, a.progress || {}, incoming);
        const displayName = clean(b.displayName, 40);
        await pool.query("update accounts set progress = $1::jsonb, display_name = coalesce(nullif($2, ''), display_name), updated_at = now() where id = $3", [JSON.stringify(merged), displayName, a.id]);
        if (displayName) {
          await pool.query("update members set name = $1 where id = $2", [displayName, a.member_id]);
          a.display_name = displayName;
        }
        a.progress = merged;
        return send(res, 200, Object.assign({ ok: true }, await accountView(a)));
      }
      return send(res, 200, Object.assign({ state: await state() }, await accountView(a)));
    }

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
