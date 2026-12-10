/* Phish Basket core: reads a saved email and looks for signs of phishing and spoofing.
   No page, no network of its own: the online checks get a resolver function handed in.
   Runs in the browser and in Node (for the tests). */
(function (root) {
"use strict";
const PB = {};

/* ---------- bytes and text ---------- */
const latin1 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192)); return s; };
const toBytes = (s) => { const u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i) & 255; return u; };
function decodeText(bytes, charset) {
  try { return new TextDecoder(String(charset || "utf-8").trim().toLowerCase()).decode(bytes); }
  catch (e) { return new TextDecoder("utf-8").decode(bytes); }
}
function b64(s) {
  s = s.replace(/[^A-Za-z0-9+/]/g, ""); if (s.length % 4 === 1) s = s.slice(0, -1);
  try { return toBytes(atob(s)); } catch (e) { return new Uint8Array(0); }
}
const qp = (s) => s.replace(/=\r?\n/g, "").replace(/=([0-9A-Fa-f]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
function decodeWords(s) {                                   // =?utf-8?B?...?= in headers
  return String(s || "").replace(/(\?=)\s+(=\?)/g, "$1$2").replace(/=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=/g, (m, cs, enc, data) => {
    const bytes = enc.toLowerCase() === "b" ? b64(data) : toBytes(qp(data.replace(/_/g, " ")));
    return decodeText(bytes, cs.split("*")[0]);
  });
}
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®", hellip: "…", mdash: "—", ndash: "–", rsquo: "’", lsquo: "‘", ldquo: "“", rdquo: "”", zwnj: "", zwj: "", shy: "" };
const entities = (s) => s.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (m, e) => {
  if (e[0] === "#") { const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); try { return String.fromCodePoint(n); } catch (x) { return ""; } }
  return Object.prototype.hasOwnProperty.call(ENT, e) ? ENT[e] : m;
});
// One pass over the HTML, the way a browser reads tags. No backtracking, so crafted input cannot stall the page.
function tokens(html) {
  const s = String(html || ""), low = s.toLowerCase(), out = [], ws = /\s|\//, attr = /([^\s\/>"'=<][^\s\/>=]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/y;
  let i = 0;
  while ((i = s.indexOf("<", i)) >= 0) {
    if (s.startsWith("<!--", i)) { const e = s.indexOf("-->", i + 4), end = e < 0 ? s.length : e + 3; out.push({ name: "!", start: i, end }); i = end; continue; }
    const m = /^<(\/?)([a-zA-Z][\w:-]*)/.exec(s.slice(i, i + 80));
    if (!m) { if (s[i + 1] === "!" || s[i + 1] === "?") { const e = s.indexOf(">", i); const end = e < 0 ? s.length : e + 1; out.push({ name: "!", start: i, end }); i = end; } else i++; continue; }
    const t = { name: m[2].toLowerCase(), close: !!m[1], start: i, attrs: Object.create(null) }; let j = i + m[0].length, done = false;
    while (j < s.length) {
      if (s[j] === ">") { j++; done = true; break; }
      if (ws.test(s[j])) { j++; continue; }
      attr.lastIndex = j; const a = attr.exec(s);
      if (!a) { j++; continue; }
      const k = a[1].toLowerCase(); if (!(k in t.attrs)) t.attrs[k] = a[2] !== undefined ? a[2] : a[3] !== undefined ? a[3] : a[4] || "";
      j = attr.lastIndex;
    }
    if (!done) { out.push({ name: "!", start: i, end: s.length }); break; }
    t.end = j; out.push(t); i = j;
    if (!t.close && (t.name === "script" || t.name === "style" || t.name === "title")) {       // their content is not text
      const e = low.indexOf("</" + t.name, j), end = e < 0 ? s.length : e; if (end > j) out.push({ name: "!", start: j, end }); i = end;
    }
  }
  return out;
}
const BREAKS = /^(p|div|tr|li|h[1-6]|table|blockquote)$/;
function htmlToText(html) {
  const s = String(html || ""), parts = []; let at = 0;
  for (const t of tokens(s)) { parts.push(s.slice(at, t.start), t.name === "br" || (t.close && BREAKS.test(t.name)) ? "\n" : " "); at = t.end; }
  parts.push(s.slice(at));
  return entities(parts.join("")).replace(/[ \t\u00a0]+/g, " ").replace(/ ?\n ?/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
}
// one value, one line: nothing taken from a mail may start a new line in a saved report or list
PB.oneLine = (s) => String(s === null || s === undefined ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, " ");
PB.htmlToText = htmlToText;

/* ---------- headers and MIME ---------- */
function parseHeaders(block) {
  const out = []; let cur = null;
  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && cur) { cur.raw += "\r\n" + line; continue; }
    const i = line.indexOf(":"); if (i < 1) { cur = null; continue; }
    cur = { name: line.slice(0, i), lname: line.slice(0, i).trim().toLowerCase(), raw: line }; out.push(cur);
  }
  for (const h of out) {
    let v = h.raw.slice(h.raw.indexOf(":") + 1).replace(/\r\n(?=[ \t])/g, "").trim();
    if (/[\x80-\xff]/.test(v)) v = decodeText(toBytes(v), "utf-8");
    h.value = v.length > 16000 ? v.slice(0, 16000) : v;
  }
  return out;
}
function params(value) {                                     // "text/html; charset=utf-8; name=x"
  const v = String(value || ""), i = v.indexOf(";"), p = {}, parts = {};
  const re = /;\s*([\w.-]+)(\*\d+)?(\*)?\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))/g; let m;
  while ((m = re.exec(i < 0 ? "" : v.slice(i)))) {
    const key = m[1].toLowerCase(); let val = m[4] !== undefined ? m[4].replace(/\\(.)/g, "$1") : m[5].trim();
    if (m[3]) { val = val.replace(/^[^']*'[^']*'/, ""); try { val = decodeURIComponent(val); } catch (e) {} }
    parts[key] = (parts[key] || "") + val;
  }
  for (const k in parts) p[k] = decodeWords(parts[k]);
  return { value: (i < 0 ? v : v.slice(0, i)).trim().toLowerCase(), params: p };
}
function splitMessage(s) {
  if (/^\r?\n/.test(s)) return { head: "", body: s.replace(/^\r?\n/, "") };
  const m = /\r?\n\r?\n/.exec(s); if (!m) return { head: s, body: "" };
  return { head: s.slice(0, m.index), body: s.slice(m.index + m[0].length) };
}
function parsePart(s, depth) {
  const { head, body } = splitMessage(s), headers = parseHeaders(head);
  const get = (n) => { const h = headers.find((x) => x.lname === n); return h ? h.value : ""; };
  const ct = params(get("content-type") || "text/plain"), part = { headers, type: ct.value || "text/plain", ctParams: ct.params, parts: [] };
  if (part.type.startsWith("multipart/") && ct.params.boundary && depth < 12) {
    const segs = body.split("--" + ct.params.boundary);
    for (let i = 1; i < segs.length; i++) {
      if (segs[i].startsWith("--")) break;
      part.parts.push(parsePart(segs[i].replace(/^[ \t]*\r?\n/, "").replace(/\r?\n$/, ""), depth + 1));
    }
    return part;
  }
  const cte = get("content-transfer-encoding").toLowerCase();
  part.bytes = cte === "base64" ? b64(body) : cte === "quoted-printable" ? toBytes(qp(body)) : toBytes(body);
  const disp = params(get("content-disposition"));
  part.disposition = disp.value; part.filename = disp.params.filename || ct.params.name || "";
  part.cid = get("content-id").replace(/[<>]/g, "");
  return part;
}
function parseAddresses(value) {
  const out = []; let cur = "", q = false, a = 0;
  for (const ch of String(value || "") + ",") {
    if (ch === '"') q = !q; else if (!q && ch === "<") a++; else if (!q && ch === ">") a = Math.max(0, a - 1);
    if (ch === "," && !q && !a) { if (cur.trim()) out.push(cur.trim()); cur = ""; } else cur += ch;
  }
  return out.map((tok) => {
    const lt = tok.lastIndexOf("<"), m = lt >= 0 && tok.endsWith(">") && tok.indexOf(">", lt) === tok.length - 1 ? [tok, tok.slice(0, lt), tok.slice(lt + 1, -1)] : null, addr = (m ? m[2] : tok).trim().toLowerCase().slice(0, 320);
    const name = decodeWords(m ? m[1].trim().replace(/^"([\s\S]*)"$/, "$1").replace(/\\(.)/g, "$1") : "").trim().slice(0, 500);
    return { name, addr, domain: addr.includes("@") ? addr.slice(addr.lastIndexOf("@") + 1) : "" };
  });
}
PB.parseAddresses = parseAddresses;

const TWO_LEVEL = new Set("co.uk org.uk ac.uk gov.uk me.uk ltd.uk com.au net.au org.au gov.au edu.au co.nz org.nz co.jp ne.jp or.jp ac.jp com.br com.mx com.ar com.co com.tr com.sa com.eg com.cn com.hk com.sg com.my com.ph com.pk com.ng com.ua co.in co.id co.il co.kr co.za co.th co.ke com.tw com.vn com.pl com.pt com.es com.gr com.qa com.kw com.jo com.lb com.om com.bh net.sa org.sa gov.sa edu.sa".split(" "));
function orgDomain(d) {                                      // example.co.uk from mail.example.co.uk (short built-in list, not the full public suffix list)
  d = String(d || "").toLowerCase().replace(/\.$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(d) || d.includes(":")) return d;          // a number address has no owner name
  const l = d.split(".");
  if (l.length <= 2) return l.join(".");
  return l.slice(TWO_LEVEL.has(l.slice(-2).join(".")) ? -3 : -2).join(".");
}
PB.orgDomain = orgDomain;

PB.parse = function (input) {
  const u8 = input instanceof Uint8Array ? input : typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  let raw = latin1(u8).replace(/^\uFEFF/, "").replace(/^(\xef\xbb\xbf)/, "").replace(/^From [^\n]*\n/, "").replace(/^\s+/, "");
  const top = parsePart(raw, 0), sp = splitMessage(raw);
  const msg = { headers: top.headers, rawBody: sp.body, text: "", html: "", attachments: [], size: u8.length };
  msg.get = (n) => { const h = msg.headers.find((x) => x.lname === n); return h ? h.value : ""; };
  msg.all = (n) => msg.headers.filter((x) => x.lname === n).map((x) => x.value);
  (function walk(p) {
    if (p.parts.length) { p.parts.forEach(walk); return; }
    if (!p.bytes) return;
    const isAtt = p.disposition === "attachment" || (p.filename && p.type !== "text/plain" && p.type !== "text/html") || !/^text\/(plain|html)$/.test(p.type);
    if (!isAtt) {
      const t = decodeText(p.bytes, p.ctParams.charset);
      if (p.type === "text/html") msg.html += (msg.html ? "\n" : "") + t; else msg.text += (msg.text ? "\n" : "") + t;
      return;
    }
    if (p.type.startsWith("multipart/")) return;
    msg.attachments.push({ name: p.filename || (p.type === "message/rfc822" ? "forwarded message.eml" : ""), type: p.type, bytes: p.bytes, size: p.bytes.length, inline: p.disposition !== "attachment" && !!p.cid });
  })(top);
  // pictures written straight into the HTML count too: a QR code can hide there
  let n = 0;
  for (const t of tokens(msg.html)) {
    if (t.name !== "img" || n >= 20) continue;
    const src = t.attrs.src || "", dm = /^data:(image\/[\w.+-]{1,40});base64,/i.exec(src.slice(0, 80)); if (!dm) continue;
    const bytes = b64(src.slice(dm[0].length)); msg.attachments.push({ name: "picture in the message " + (++n), type: dm[1].toLowerCase(), bytes, size: bytes.length, inline: true });
  }
  msg.subject = decodeWords(msg.get("subject"));
  msg.from = parseAddresses(msg.get("from")); msg.replyTo = parseAddresses(msg.get("reply-to")); msg.to = parseAddresses(msg.get("to")).concat(parseAddresses(msg.get("cc")));
  msg.returnPath = parseAddresses(msg.get("return-path"))[0] || null;
  msg.date = msg.get("date");
  // what a mail app shows is the HTML part, so that is what gets judged and shown; the plain-text part is checked as well
  const shown = htmlToText(msg.html), plain = msg.text.trim(), flat = (x) => x.replace(/\s+/g, " ").trim().toLowerCase();
  msg.bodyText = shown || msg.text;
  msg.plainText = shown && plain && flat(plain) !== flat(shown) ? msg.text : "";
  msg.looksLikeEmail = !!(msg.get("from") || msg.get("received") || msg.get("subject") || msg.get("date"));
  return msg;
};

/* ---------- what the receiving server recorded ---------- */
function parseAuthResults(value) {
  const res = { server: "", methods: [] }, segs = String(value).split(";");
  if (segs.length && !/=/.test(segs[0].replace(/\([^)]*\)/g, ""))) res.server = segs.shift().trim().split(/\s+/)[0] || "";
  for (const seg of segs) {
    const m = /^\s*([a-z][\w-]*)\s*=\s*([a-z]+)/i.exec(seg); if (!m) continue;
    const props = {}, re = /([a-z][\w.-]{0,60})=([^\s;()]{1,500})/gi; let p; const rest = seg.slice(m[0].length).replace(/\([^)]*\)/g, " ");
    while ((p = re.exec(rest))) props[p[1].toLowerCase()] = p[2].replace(/^"|"$/g, "");
    res.methods.push({ method: m[1].toLowerCase(), result: m[2].toLowerCase(), props, comment: (seg.match(/\(([^)]*)\)/) || [])[1] || "" });
  }
  return res;
}
PB.parseAuthResults = parseAuthResults;

/* ---------- addresses on the internet ---------- */
function ip4ToInt(s) { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s); if (!m || m.slice(1).some((x) => +x > 255)) return null; return ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0; }
function ip6ToBig(s) {
  s = String(s).toLowerCase().split("%")[0]; if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(":")) return null;
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) { const n = ip4ToInt(v4[1]); if (n === null) return null; s = s.slice(0, v4.index) + (n >>> 16).toString(16) + ":" + (n & 65535).toString(16); }
  const halves = s.split("::"); if (halves.length > 2) return null;
  const a = halves[0] ? halves[0].split(":") : [], b = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 ? a.length !== 8 : a.length + b.length > 7) return null;
  const g = a.concat(new Array(halves.length === 2 ? 8 - a.length - b.length : 0).fill("0"), b); let n = 0n;
  for (const x of g) { if (!/^[0-9a-f]{1,4}$/.test(x)) return null; n = (n << 16n) | BigInt(parseInt(x, 16)); }
  return n;
}
function ipInCidr(ip, net, bits) {
  const a4 = ip4ToInt(ip), n4 = ip4ToInt(net);
  if (a4 !== null && n4 !== null) { const b = bits === undefined || bits === "" ? 32 : +bits; if (!(b >= 0 && b <= 32)) return false; return b === 0 ? true : (a4 >>> (32 - b)) === (n4 >>> (32 - b)); }
  const a6 = ip6ToBig(ip), n6 = ip6ToBig(net);
  if (a6 !== null && n6 !== null) { const b = bits === undefined || bits === "" ? 128 : +bits; if (!(b >= 0 && b <= 128)) return false; return (a6 >> BigInt(128 - b)) === (n6 >> BigInt(128 - b)); }
  return false;
}
function isPublicIp(ip) {
  const n = ip4ToInt(ip);
  if (n !== null) return !["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8"].some((c) => ipInCidr(ip, c.split("/")[0], c.split("/")[1]));
  if (ip6ToBig(ip) === null) return false;
  return !["::1/128", "fe80::/10", "fc00::/7", "::/128"].some((c) => ipInCidr(ip, c.split("/")[0], c.split("/")[1]));
}
PB.ipInCidr = ipInCidr; PB.isPublicIp = isPublicIp;

/* ---------- the route ---------- */
function parseRoute(msg) {
  const hops = msg.all("received").map((v) => {
    const semi = v.lastIndexOf(";"), when = semi >= 0 ? Date.parse(v.slice(semi + 1).replace(/\([^)]*\)/g, "").trim()) : NaN;
    const ips = []; let m; const re = /[\[(](?:IPv6:)?([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}|\d{1,3}(?:\.\d{1,3}){3})[\])]/g;
    while ((m = re.exec(v))) ips.push(m[1]);
    // "from announced-name (looked-up-name [address])": only the part in brackets was written by the receiving server
    const hm = /^from\s+(\S+)(?:\s+\(([^()]{0,300})\))?/i.exec(v), inner = hm && hm[2] !== undefined ? hm[2] : null;
    const rdns = inner === null ? null : (/^\s*([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,10}\.[a-z]{2,})\.?(?=\s|\[|$)/i.exec(inner) || [])[1] || "";
    return { owner: rdns === null ? (hm ? hm[1] : "") : rdns, from: (/^from\s+(\S+)/i.exec(v) || [])[1] || "", by: (/\bby\s+(\S+)/i.exec(v) || [])[1] || "", with: (/\bwith\s+(\S+)/i.exec(v) || [])[1] || "",
      ip: ips.find(isPublicIp) || ips[0] || "", time: isNaN(when) ? null : when, raw: v };
  });
  // the hand-over from the sender's side to the receiver's side: the newest hop where the two server names belong to different owners
  const pub = hops.filter((h) => h.ip && isPublicIp(h.ip));
  const firstPublic = pub.find((h) => h.by && orgDomain(h.owner) !== orgDomain(h.by)) || pub[0];
  const order = hops.slice().reverse();                      // oldest first
  for (let i = 1; i < order.length; i++) order[i].delay = order[i].time !== null && order[i - 1].time !== null ? Math.round((order[i].time - order[i - 1].time) / 1000) : null;
  return { hops: order, sendingIp: firstPublic ? firstPublic.ip : "" };
}

/* ---------- names that get imitated ---------- */
const BRANDS = [
  ["PayPal", ["paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.it", "paypal.es", "paypal.me"]], ["Microsoft", ["microsoft.com", "office.com", "office365.com", "outlook.com", "live.com", "microsoftonline.com", "sharepoint.com", "onmicrosoft.com", "linkedin.com"]],
  ["Office 365", ["microsoft.com", "office.com", "office365.com", "microsoftonline.com"]], ["Outlook", ["microsoft.com", "outlook.com", "live.com", "office.com"]],
  ["Apple", ["apple.com", "icloud.com"]], ["iCloud", ["apple.com", "icloud.com"]], ["Amazon", ["amazon.com", "amazonses.com", "amazon.co.uk", "amazon.de", "amazon.ae", "amazon.sa", "amazon.fr", "amazon.in", "amazon.co.jp", "amazon.es", "amazon.it", "amazon.nl", "amazon.ca", "amazon.com.au", "amazon.com.br", "amazon.com.mx", "amazon.se", "amazon.pl", "amazon.com.tr", "amazon.eg", "amazon.sg"]],
  ["Google", ["google.com", "youtube.com", "googlemail.com", "google.co.uk", "google.de", "google.fr", "google.es", "google.it", "google.ae", "google.co.in", "google.ca", "google.com.au"]], ["Netflix", ["netflix.com"]], ["DHL", ["dhl.com", "dhl.de", "dhl.co.uk", "dhl.fr", "dhl.nl"]], ["FedEx", ["fedex.com"]], ["UPS", ["ups.com"]], ["USPS", ["usps.com"]],
  ["Facebook", ["facebook.com", "facebookmail.com", "meta.com"]], ["Instagram", ["instagram.com"]], ["WhatsApp", ["whatsapp.com"]], ["LinkedIn", ["linkedin.com"]],
  ["Dropbox", ["dropbox.com", "dropboxmail.com"]], ["DocuSign", ["docusign.com", "docusign.net"]], ["Adobe", ["adobe.com"]], ["Spotify", ["spotify.com"]], ["eBay", ["ebay.com", "ebay.co.uk", "ebay.de", "ebay.fr", "ebay.it", "ebay.es", "ebay.com.au", "ebay.ca"]],
  ["Binance", ["binance.com"]], ["Coinbase", ["coinbase.com"]], ["Stripe", ["stripe.com"]], ["Revolut", ["revolut.com"]], ["Steam", ["steampowered.com", "steamcommunity.com"]],
  ["Chase", ["chase.com"]], ["Wells Fargo", ["wellsfargo.com"]], ["Bank of America", ["bankofamerica.com"]], ["HSBC", ["hsbc.com", "hsbc.co.uk"]], ["Booking.com", ["booking.com"]],
];
const brandKey = (n) => n.toLowerCase().replace(/[^a-z0-9]/g, "");
const brandOwns = (name, domains, org) => domains.includes(org);
// anyone can open an address at these, so as a SENDER they never speak for the company that runs them
const OPEN_MAIL = new Set("outlook.com live.com hotmail.com onmicrosoft.com gmail.com googlemail.com icloud.com yahoo.com".split(" "));
function brandIn(text) {                                     // which imitated name appears in this text
  for (const [name, domains] of BRANDS) {
    const re = new RegExp("(^|[^A-Za-z0-9])" + name.replace(/[.]/g, "\\.").replace(/ /g, "\\s*") + "($|[^A-Za-z0-9])", name.length <= 4 ? "" : "i");
    if (re.test(text)) return { name, domains };
  }
  return null;
}
function lev(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 9; const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}
function lookalike(domain) {                                 // paypa1.example, paypal-secure.example, micros0ft.example
  const org = orgDomain(domain), label = org.split(".")[0];
  const norm = label.replace(/0/g, "o").replace(/[1!|]/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/4/g, "a").replace(/rn/g, "m").replace(/vv/g, "w").replace(/-/g, "");
  for (const [name, domains] of BRANDS) {
    const k = brandKey(name); if (k.length < 5) continue;
    if (BRANDS.some(([n2, d2]) => brandOwns(n2, d2, org))) return null;
    if (label === k) return { name, how: "uses the name " + name + " under a different ending than the real " + domains[0] };
    if (norm === k) return { name, how: "swaps characters to look like " + name };
    if (label.includes(k)) return { name, how: "puts the name " + name + " inside a longer name" };
    if (norm.includes(k)) return { name, how: "swaps characters to look like " + name + ", inside a longer name" };
    if (k.length >= 6 && lev(norm, k) === 1) return { name, how: "is one character away from " + name };
  }
  return null;
}
PB.lookalike = lookalike;

/* ---------- links ---------- */
const SHORTENERS = new Set("bit.ly t.co tinyurl.com goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at rb.gy t.ly tiny.cc lnkd.in s.id bl.ink qrco.de".split(" "));
const ODD_TLDS = new Set("zip mov top xyz click link tk ml ga cf gq icu cam rest quest monster cyou buzz work support live shop".split(" "));
function unwrap(u) {                                         // look through the safe-link rewriters mail systems add
  try {
    const h = u.hostname.toLowerCase();
    if (h.endsWith("safelinks.protection.outlook.com") && u.searchParams.get("url")) return new URL(u.searchParams.get("url"));
    if ((h === "www.google.com" || h === "google.com") && u.pathname === "/url" && (u.searchParams.get("q") || u.searchParams.get("url"))) return new URL(u.searchParams.get("q") || u.searchParams.get("url"));
    const v3 = /\/v3\/__(.+?)__;/.exec(u.href); if (h.endsWith("urldefense.com") && v3) return new URL(v3[1]);
  } catch (e) {}
  return null;
}
function checkUrl(href, shown) {
  const out = { href, shown: shown || "", host: "", flags: [], points: 0 }, ranked = [];
  const flag = (pts, text) => { ranked.push([pts, text]); ranked.sort((a, b) => b[0] - a[0]); out.flags = ranked.map((x) => x[1]); out.points += pts; };   // worst first
  const scheme = (/^\s*([a-z][a-z0-9+.-]*):/i.exec(href) || [])[1];
  if (scheme && /^(javascript|data|vbscript|file)$/i.test(scheme)) { flag(25, "does not open a web page: it runs code or opens a local file (" + scheme.toLowerCase() + ":)"); return out; }
  if (scheme && /^(mailto|tel|sms|cid)$/i.test(scheme)) { out.skip = true; return out; }
  let u; try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(href) ? href : "http://" + href); } catch (e) { out.skip = true; return out; }
  const inner = unwrap(u); if (inner) { out.via = u.hostname; u = inner; out.href = u.href; }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, ""); out.host = host; out.org = orgDomain(host);
  if (ip4ToInt(host) !== null || ip6ToBig(host) !== null) flag(20, "goes to a bare number address instead of a name");
  if (u.username || /^[a-z]+:\/\/[^\/?#]*@/i.test(href)) flag(20, "has an @ in the address, so the real destination is the part after it (" + host + ")");
  if (/(^|\.)xn--/.test(host) || /[^\x00-\x7f]/.test(host)) flag(15, "uses letters from another alphabet, which can imitate a known name");
  if (SHORTENERS.has(host)) flag(10, "is a link shortener, which hides where it leads");
  const tld = host.split(".").pop(); if (ODD_TLDS.has(tld)) flag(6, "ends in ." + tld + ", an ending often used for throwaway sites");
  if (u.protocol === "http:") flag(3, "is not encrypted (http)");
  const lk = ip4ToInt(host) === null ? lookalike(host) : null; if (lk) flag(25, "imitates a known name: the address " + lk.how);
  else { const sub = host.slice(0, Math.max(0, host.length - out.org.length)); const b = sub && brandIn(sub.replace(/[.-]/g, " ")); if (b && !brandOwns(b.name, b.domains, out.org)) flag(20, "puts " + b.name + " in front of someone else's address (" + out.org + ")"); }
  if (host.split(".").length >= 6) flag(4, "has an unusually long chain of sub-names");
  if (/[?&][\w-]*(url|redirect|redir|next|goto|dest|continue)=https?(:|%3a)/i.test(u.search)) flag(5, "passes you on to a second address written inside the link");
  const sm = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[\/\s:?]|$)/i.exec((shown || "").trim());
  if (sm && sm[1].toLowerCase() !== "www" && orgDomain(sm[1].toLowerCase().replace(/^www\./, "")) !== out.org) { flag(25, "shows " + sm[1].toLowerCase() + " but really goes to " + host); out.mismatch = true; }
  return out;
}
PB.checkUrl = checkUrl;
function extractLinks(msg) {
  const seen = new Map(), add = (href, shown, kind) => {
    href = PB.oneLine(entities(String(href || "").slice(0, 4000))).trim(); if (!href || href[0] === "#") return;
    const k = href + "\n" + (shown || ""); if (seen.has(k)) return; const c = checkUrl(href, shown); if (c.skip) return; c.kind = kind; seen.set(k, c);
  };
  const html = msg.html || ""; let m;
  const list = tokens(html);
  for (let i = 0; i < list.length && seen.size < 2000; i++) {
    const t = list[i]; if (t.close) continue;
    if (t.name === "a" || t.name === "area") {
      let end = html.length; for (let j = i + 1; j < list.length; j++) if (list[j].name === "a") { end = list[j].start; break; }
      add(t.attrs.href, t.name === "a" ? htmlToText(html.slice(t.end, Math.min(end, t.end + 4000))).replace(/\s+/g, " ").slice(0, 200) : "", "link");
    } else if (t.name === "form") add(t.attrs.action, "", "form");
  }
  const ure = /\bhttps?:\/\/[^\s<>"')\]]+/gi, text = msg.text || (html ? "" : msg.bodyText);
  while ((m = ure.exec(text)) && seen.size < 2000) { let u = m[0].slice(0, 4000), n = u.length; while (n && ".,;:!?".includes(u[n - 1])) n--; add(u.slice(0, n), "", "link"); }
  return [...seen.values()];
}

/* ---------- attachments ---------- */
const EXT_RUN = new Set("exe scr com pif bat cmd js jse vbs vbe wsf wsh ps1 hta jar msi msp lnk cpl reg dll chm iso img vhd vhdx appx msix apk".split(" "));
const EXT_MACRO = new Set("docm xlsm pptm dotm xlam xlsb ppam".split(" "));
const EXT_WEB = new Set("html htm shtml xhtml svg mht mhtml".split(" "));
const EXT_ARCHIVE = new Set("zip rar 7z gz tar ace cab arj z".split(" "));
function checkAttachment(a, bodyText) {
  const flags = [], name = a.name || "", parts = name.toLowerCase().split("."), ext = parts.length > 1 ? parts.pop() : "", b = a.bytes, magic = (...x) => x.every((v, i) => b[i] === v);
  let points = 0; const flag = (pts, text) => { flags.push(text); points += pts; };
  const isImage = a.type.startsWith("image/");
  if (EXT_RUN.has(ext)) flag(35, "a ." + ext + " file can run a program on your computer when opened");
  else if (EXT_MACRO.has(ext)) flag(25, "a ." + ext + " Office file can carry macros, which are small programs");
  else if (EXT_WEB.has(ext) && !(ext === "svg" && a.inline)) flag(20, "a ." + ext + " file opens in the browser and can show a fake sign-in page from your own disk");
  else if (EXT_ARCHIVE.has(ext)) flag(8, "an archive hides its contents from mail filters");
  if (parts.length >= 2 && ext && /^(pdf|doc|docx|xls|xlsx|txt|jpg|jpeg|png|gif|mp3|mp4)$/.test(parts[parts.length - 1]) && (EXT_RUN.has(ext) || EXT_WEB.has(ext))) flag(15, "two endings in the name (." + parts[parts.length - 1] + "." + ext + ") to look like a harmless file");
  if (magic(0x4d, 0x5a) && !/^(exe|dll|scr|com|cpl|msi)$/.test(ext)) flag(35, "it is a Windows program, whatever its name says");
  if (magic(0x50, 0x4b, 3, 4) && (b[6] & 1)) flag(20, "the archive is locked with a password, so no filter could look inside" + (/\bpassword\b|\bpasscode\b/i.test(bodyText) ? "; the message itself gives a password, which is a common trick" : ""));
  if (magic(0xd0, 0xcf, 0x11, 0xe0) && /^(doc|xls|ppt)$/.test(ext)) flag(8, "an old-format Office file, which can carry macros");
  if (/[\u202e\u202d\u200f]/.test(name)) flag(25, "the name contains a hidden character that reverses the text, to disguise the real ending");
  if (!name && !isImage && a.type !== "text/calendar") flag(2, "it has no name");
  return { name: name || "(no name)", type: a.type, size: a.size, ext, inline: !!a.inline, flags, points };
}

/* ---------- wording ---------- */
const PHRASES = [
  ["urgency", 8, "pressure to act fast", [/\burgent(ly)?\b/i, /\bimmediate(ly)?\b/i, /\bwithin (the next )?\d+ ?(hours?|hrs?|days?|minutes?)\b/i, /\b(will be|has been|was|is) (suspended|closed|locked|deactivated|terminated|restricted|disabled|deleted|blocked)\b/i, /\bfinal (notice|warning|reminder)\b/i, /\blast (warning|chance|reminder)\b/i, /\bact now\b/i, /\baction required\b/i, /\bunusual (activity|sign-?in|login)\b/i, /\bunauthori[sz]ed\b/i, /\bsuspicious (activity|login|sign-?in)\b/i, /\b(about|going) to expire\b/i, /\bexpires? (today|soon|in)\b/i, /\bas soon as possible\b/i]],
  ["credentials", 10, "asks you to sign in or confirm details", [/\b(verify|confirm|validate|update|re-?activate|restore|unlock) (your|the) (account|identity|password|e-?mail|mailbox|details|information|payment|billing|card)\b/i, /\b(log ?in|sign ?in) (to|here|now|below)\b/i, /\bpassword (will |has |is )?(expire|expired|expiring)\b/i, /\breset your password\b/i, /\benter your (password|credentials|pin|card)\b/i, /\bclick (here|below|the (link|button))\b/i, /\bkeep (your|the same) password\b/i, /\bsecurity (check|update|alert)\b/i]],
  ["money", 10, "asks for money or promises it", [/\bgift ?cards?\b/i, /\bwire transfer\b/i, /\bbitcoin\b|\bcrypto(currency)?\b|\busdt\b/i, /\bbank (transfer|details|account)\b/i, /\b(new|change of|updated) bank details\b/i, /\bpayment (failed|declined|overdue|pending|was unsuccessful)\b/i, /\boutstanding (invoice|payment|balance)\b/i, /\brefund\b/i, /\byou(('| ha)ve| have) won\b/i, /\blottery\b|\binheritance\b|\bbeneficiary\b/i, /\bwestern union\b|\bmoneygram\b/i, /\bcustoms (fee|charge|duty)\b|\bdelivery fee\b/i]],
];
PB.PHRASES = PHRASES;
const GREETING = /^[^\S\r\n]*(dear|hello|hi|greetings)[ ,]{1,10}(valued |dear )?(customer|user|client|member|account holder|sir|madam|sir\/madam|friend|e-?mail user|subscriber|beneficiary)\b/im;

// providers that add their own check result to every mail they receive
const ALWAYS_STAMPS = new Set("google.com outlook.com yahoo.com protonmail.ch".split(" "));

/* ---------- the analysis ---------- */
PB.analyze = function (msg) {
  const f = [], add = (group, sev, points, title, detail, extra) => f.push(Object.assign({ group, sev, points, title, detail: detail || "" }, extra || {}));
  const from = msg.from[0] || { name: "", addr: "", domain: "" }, fromOrg = orgDomain(from.domain);

  // sender
  if (!msg.get("from")) add("sender", "high", 20, "There is no From line", "Every real email says who it is from.");
  if (msg.from.length > 1) add("sender", "med", 15, "The From line names more than one sender", msg.from.map((a) => a.addr).join(", "));
  const inName = /[\w.+-]{1,64}@[\w-]{1,63}(\.[\w-]{1,63}){1,8}/.exec(from.name);
  if (inName && orgDomain(inName[0].split("@")[1].toLowerCase()) !== fromOrg) add("sender", "high", 25, "The sender's name is written to look like a different address", "The name shows " + inName[0] + ", but the mail really comes from " + from.addr + ". Mail apps often show only the name.", { evidence: msg.get("from") });
  const nameBrand = brandIn(from.name);
  if (nameBrand && from.domain && (OPEN_MAIL.has(fromOrg) || !brandOwns(nameBrand.name, nameBrand.domains, fromOrg))) add("sender", "high", 25, "The name says " + nameBrand.name + ", the address does not", "The sender calls itself “" + from.name + "” but writes from " + from.domain + ", which is not an address " + nameBrand.name + " uses.", { evidence: msg.get("from") });
  const lk = from.domain ? lookalike(from.domain) : null;
  if (lk) add("sender", "high", 30, "The sender's address imitates " + lk.name, from.domain + " " + lk.how + ".", { evidence: from.addr });
  if (/(^|\.)xn--/.test(from.domain) || /[^\x00-\x7f]/.test(from.domain)) add("sender", "high", 20, "The sender's address uses letters from another alphabet", "Such letters can look identical to ordinary ones and imitate a known name.", { evidence: from.addr });
  // a second copy of a header lets the app show one thing while a signature covers the other
  if (msg.all("from").length > 1) add("sender", "high", 30, "The mail has more than one From line", "Real mail has exactly one. Your mail app may show a different sender from the one that was checked.", { evidence: msg.all("from").slice(0, 3).join("  |  ") });
  if (msg.all("subject").length > 1) add("sender", "med", 15, "The mail has more than one Subject line", "Real mail has exactly one; a second one can slip text past a signature.");
  const rt = msg.replyTo[0];
  if (rt && rt.domain && from.domain && orgDomain(rt.domain) !== fromOrg) add("sender", "med", 15, "Replies go to a different address", "The mail comes from " + from.addr + ", but your answer would go to " + rt.addr + ".", { evidence: "Reply-To: " + msg.get("reply-to") });
  const rp = msg.returnPath;
  if (rp && rp.domain && from.domain && orgDomain(rp.domain) !== fromOrg) add("sender", "info", 2, "The technical sender differs from the visible one", "Bounces go to " + rp.domain + ". Newsletters sent through a mailing service do this too, so on its own it means little.", { evidence: "Return-Path: " + msg.get("return-path") });
  if (/^(re|fw|fwd|aw|wg)\s*:/i.test(msg.subject) && !msg.get("in-reply-to") && !msg.get("references")) add("sender", "low", 6, "It claims to be a reply, but is not one", "The subject starts with “" + msg.subject.split(":")[0] + ":” while the mail refers to no earlier message.");
  if (msg.looksLikeEmail && !msg.get("message-id")) add("sender", "low", 3, "The mail has no message number", "Normal mail programs always add one (Message-ID).");
  if (/undisclosed|^$/.test(msg.get("to").toLowerCase()) && msg.looksLikeEmail) add("sender", "low", 3, "You are not named as the recipient", "The mail was sent to hidden recipients, as mass mailings are.");

  // authentication, as recorded on arrival
  // The sender can write these headers too. One is believed only when it sits above the line in which your provider noted the
  // sender's address (nothing the sender wrote can be there), or when it comes from a large provider that always adds its own on top.
  const hs = msg.headers, cut = hs.findIndex((h) => h.lname === "received" && (h.value.match(/\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}/gi) || []).some(isPublicIp));
  const byHost = (/\bby\s+([^\s;]+)/i.exec(msg.get("received")) || [])[1] || "", byOrg = orgDomain(byHost.toLowerCase());
  const ars = []; hs.forEach((h, i) => { if (h.lname === "authentication-results") ars.push(Object.assign(parseAuthResults(h.value), { at: i })); });
  const top = ars[0], auth = { source: "", verified: false, spf: null, dkim: null, dmarc: null, senderIp: "" };
  const trusted = (at, server) => at >= 0 && ((cut >= 0 && at < cut) || (ALWAYS_STAMPS.has(byOrg) && (server ? orgDomain(server) === byOrg : byOrg === "outlook.com")));
  const rspfAt = hs.findIndex((h) => h.lname === "received-spf"), rspf = rspfAt >= 0 ? hs[rspfAt].value : "";
  const arTrusted = !!top && trusted(top.at, top.server);
  const rspfTrusted = rspfAt >= 0 && ((cut >= 0 && rspfAt < cut) || ALWAYS_STAMPS.has(byOrg));
  const spfNote = [];
  if (top) {
    auth.source = top.server || "the receiving server"; auth.verified = arTrusted;
    // only the newest header counts; further ones are merged only if they too are above the sender's reach
    const use = ars.filter((a) => a === top || (arTrusted && cut >= 0 && a.at < cut && a.server === top.server));
    for (const ar of use) for (const m of ar.methods) {
      if (m.method === "spf" && !auth.spf) auth.spf = m;
      if (m.method === "dmarc" && !auth.dmarc) auth.dmarc = m;
      if (m.method === "dkim" && (!auth.dkim || (m.result === "pass" && auth.dkim.result !== "pass"))) auth.dkim = m;
      const ip = /sender ip is ([0-9a-f:.]{2,45})/i.exec(m.comment) || /designates? ([0-9a-f:.]{2,45}) as/i.exec(m.comment); if (ip && !auth.senderIp && arTrusted) auth.senderIp = ip[1];
    }
  }
  if (rspf) {
    const ip = /client-ip=([0-9a-f:.]{2,45})/i.exec(rspf); if (ip && !auth.senderIp && rspfTrusted) auth.senderIp = ip[1];
    if (!auth.spf) {
      const word = (/^\s*([a-z]+)/i.exec(rspf.replace(/\([^()]*\)/g, " ")) || [])[1] || "unknown";
      auth.spf = { method: "spf", result: word.toLowerCase(), props: {}, comment: "" }; spfNote.push(rspfTrusted);
      auth.source = auth.source || "the receiving server";
    }
  }
  const spfOk = spfNote.length ? spfNote[0] : arTrusted;
  const src = " (recorded by " + (auth.source || "the receiving server") + ")";
  const passed = (ok, key, title, detail) => ok ? add("auth", "good", 0, title + " passed", detail, { key })
    : add("auth", "info", 0, title + " is recorded as passed (unverified)", "This note could have been written by the sender: nothing in the file shows that your mail provider added it" + src + ".", { key });
  if (!top && !rspf) add("auth", "info", 0, "No check result is recorded in this file", "Mail servers normally note on arrival whether the sender passed SPF, DKIM and DMARC. This file has no such note; it may have been saved from a Sent folder or had its headers removed. Switch on the online checks to test the sender's domain now.");
  else {
    const S = auth.spf, D = auth.dkim, M = auth.dmarc;
    if (S) {
      const dom = S.props["smtp.mailfrom"] || S.props["smtp.helo"] || "";
      if (S.result === "pass") passed(spfOk, "spf", "SPF", "The sending server is allowed to send for " + (dom.split("@").pop() || "its domain") + src + ".");
      else if (S.result === "fail") add("auth", "high", 25, "SPF failed", "The server that sent this is not on the list of servers allowed to send for that domain" + src + ".", { key: "spf" });
      else if (S.result === "softfail") add("auth", "med", 15, "SPF soft-failed", "The sending server is probably not allowed to send for that domain" + src + ".", { key: "spf" });
      else add("auth", "low", 5, "SPF gave no answer (" + S.result + ")", "The domain does not say which servers may send for it, or the check could not finish" + src + ".", { key: "spf" });
    }
    if (D) {
      const d = (D.props["header.d"] || (D.props["header.i"] || "").replace(/^.*@/, "")).toLowerCase();
      if (D.result === "pass") {
        if (d && fromOrg && orgDomain(d) !== fromOrg) add("auth", "low", 6, "DKIM passed, but for a different domain", "The mail is signed by " + d + ", not by " + from.domain + ". The signature proves nothing about the visible sender" + src + ".", { key: "dkim" });
        else passed(arTrusted, "dkim", "DKIM", "The mail carried a valid signature" + (d ? " from " + d : "") + " when it arrived" + src + ".");
      } else if (D.result === "fail") add("auth", "high", 20, "DKIM failed", "The signature does not match the message: it was changed after signing, or the signature is fake" + src + ".", { key: "dkim" });
      else add("auth", "low", 6, D.result === "none" ? "The mail is not signed (DKIM: none)" : "The DKIM signature could not be checked (" + D.result + ")", "Most legitimate senders sign their mail" + src + ".", { key: "dkim" });
    } else add("auth", "low", 6, "No DKIM signature was checked", "Most legitimate senders sign their mail" + src + ".", { key: "dkim" });
    if (M) {
      if (M.result === "pass") passed(arTrusted, "dmarc", "DMARC", "The visible sender " + (M.props["header.from"] || from.domain) + " matches a sender that passed the checks" + src + ". A hacked real account also passes, so this is not proof the mail is safe.");
      else if (M.result === "fail") add("auth", "high", 35, "DMARC failed", "The visible sender " + (M.props["header.from"] || from.domain) + " is not backed by SPF or DKIM. This is what a forged sender looks like" + src + ".", { key: "dmarc" });
      else add("auth", "low", 5, M.result === "none" ? "The sender's domain has no DMARC policy" : "DMARC gave no answer (" + M.result + ")", "The sender's domain publishes no policy, so receivers are not told to reject fakes" + src + ".", { key: "dmarc" });
    } else if (S || D) add("auth", "low", 4, "No DMARC result is recorded", "The receiving server did not note whether the visible sender matched" + src + ".", { key: "dmarc" });
    if ([S && S.result === "pass" && !spfOk, D && D.result === "pass" && !arTrusted, M && M.result === "pass" && !arTrusted].some(Boolean))
      add("auth", "low", 6, "The passed checks cannot be verified", "Do not count them in the mail's favour. Switch on the online checks to test the sender's domain yourself.");
    if (ars.length > 1) add("auth", "info", 0, "Only the newest check result was used", "The file holds more than one check result. Lower ones could have been written by the sender and are ignored.");
  }
  if (msg.all("dkim-signature").some((v) => /(^|;)\s*l\s*=/.test(v))) add("auth", "med", 10, "A signature covers only part of the message", "It was made with a length limit, so text can be added after signing and the signature still passes.");

  // links
  const links = extractLinks(msg), bad = links.filter((l) => l.points > 0).sort((a, b) => b.points - a.points);
  for (const l of bad.slice(0, 8)) add("links", l.points >= 20 ? "high" : l.points >= 8 ? "med" : "low", l.points, l.kind === "form" ? "A form in the mail sends what you type to " + l.host : "A link " + l.flags[0], (l.flags.length > 1 ? "Also: " + l.flags.slice(1).join("; ") + ". " : "") + (l.shown ? "Text shown: “" + l.shown.slice(0, 90) + "”." : ""), { evidence: l.href, cap: "links" });
  const els = tokens(msg.html).filter((t) => !t.close && t.name !== "!");
  if (els.some((t) => t.name === "form")) add("links", "high", 20, "The mail contains a form", "Real companies do not ask you to type passwords or card numbers into an email.", { cap: "links" });
  const outside = [...new Set(links.filter((l) => l.org && l.org !== fromOrg).map((l) => l.org))];
  if (links.length && outside.length && fromOrg) add("links", "info", 0, outside.length + " other " + (outside.length === 1 ? "site is" : "sites are") + " linked", "The links lead to " + outside.slice(0, 6).join(", ") + (outside.length > 6 ? " and more" : "") + ", not to the sender's own " + fromOrg + ". Common in newsletters; worth a look when the mail claims to be from one company.");

  // attachments
  const atts = msg.attachments.map((a) => checkAttachment(a, msg.bodyText));
  for (const a of atts.filter((x) => x.points > 0)) add("attachments", a.points >= 20 ? "high" : "med", a.points, "Attachment “" + a.name + "”: " + a.flags[0], a.flags.slice(1).join("; "), { cap: "attachments" });

  // content
  const hay = msg.subject + "\n" + msg.bodyText + "\n" + msg.plainText, hits = [];
  for (const [id, pts, label, list] of PHRASES) {
    const found = []; for (const re of list) { const m = re.exec(hay); if (m && !found.includes(m[0].toLowerCase())) found.push(m[0].toLowerCase()); }
    if (found.length) { hits.push(id); add("content", found.length > 1 ? "med" : "low", pts + Math.min(6, (found.length - 1) * 3), "The wording " + label, "Found: " + found.slice(0, 6).map((x) => "“" + x + "”").join(", ") + ".", { cap: "content" }); }
  }
  if (GREETING.test(msg.bodyText) || GREETING.test(msg.plainText)) add("content", "low", 4, "It does not address you by name", "It opens with a general greeting. A company you have an account with usually knows your name.", { cap: "content" });
  const html = msg.html || "", hidden = els.some((t) => /(display\s*:\s*none|font-size\s*:\s*0(?![.\d])|visibility\s*:\s*hidden|opacity\s*:\s*0(\.0+)?\s*(;|$))/i.test(t.attrs.style || "")
    && /^\s*[^<\s][^<]{20}/.test(html.slice(t.end, t.end + 200)));
  if (hidden) add("content", "info", 2, "The mail contains hidden text", "Some text is set to be invisible. Marketing mail uses this for the preview line; it is also used to slip past spam filters.", { cap: "content" });
  if ((msg.bodyText.match(/[\u200b\u200c\u200d\u2060\ufeff]/g) || []).length > 8) add("content", "low", 5, "Invisible characters are mixed into the words", "This breaks up words so that filters do not recognise them.", { cap: "content" });
  const imgs = els.filter((t) => t.name === "img"), pics = atts.filter((a) => a.type.startsWith("image/")).length + imgs.length;
  if (pics && msg.bodyText.replace(/\s+/g, " ").trim().length < 60) add("content", "low", 8, "The message is mostly a picture", "There is almost no text to read, so filters and this tool cannot judge the wording. Phishing mails use pictures for that reason.", { cap: "content" });
  const remote = imgs.filter((t) => /^\s*https?:/i.test(t.attrs.src || "")).length, pixel = imgs.some((t) => /^[01](px)?$/.test(t.attrs.width || "") && /^[01](px)?$/.test(t.attrs.height || ""));
  if (remote) add("content", "info", 0, remote + " picture" + (remote === 1 ? "" : "s") + " would be loaded from the internet" + (pixel ? ", including a tracking pixel" : ""), "Opening the mail normally tells the sender that you read it. This page loads none of them.");

  // route
  const route = parseRoute(msg), dateMs = Date.parse(msg.date), first = route.hops.find((h) => h.time !== null);
  if (auth.senderIp) route.sendingIp = auth.senderIp;
  if (!isNaN(dateMs) && first && Math.abs(first.time - dateMs) > 36 * 3600 * 1000) add("route", "low", 4, "The date on the mail does not match when it was sent", "The mail says " + msg.date + ", but the first server handled it " + Math.round(Math.abs(first.time - dateMs) / 3600000) + " hours apart from that.");
  const slow = route.hops.filter((h) => h.delay > 3600);
  if (slow.length) add("route", "info", 0, "The mail waited more than an hour at one server", "Delays happen for ordinary reasons; mass mailings and overloaded servers cause them.");
  if (msg.looksLikeEmail && !route.hops.length) add("route", "info", 0, "The file does not show which servers handled the mail", "There are no Received lines. The mail may have been saved before sending, or the lines were removed.");

  return { findings: f, links, attachments: atts, route, auth, from, fromOrg, phraseGroups: hits };
};

/* ---------- score ---------- */
const CAPS = { links: 45, attachments: 50, content: 30 };
PB.score = function (findings) {
  const keyed = {}, caps = {}; let total = 0;
  for (const x of findings) {
    if (x.key) keyed[x.key] = Math.max(keyed[x.key] || 0, x.points);
    else if (x.cap) caps[x.cap] = (caps[x.cap] || 0) + x.points;
    else total += x.points;
  }
  for (const k in keyed) total += keyed[k];
  for (const c in caps) total += Math.min(CAPS[c] || 100, caps[c]);
  total = Math.min(100, total);
  const flags = findings.filter((x) => x.points > 0).length;
  const level = total >= 70 ? 3 : total >= 40 ? 2 : total >= 15 ? 1 : 0;
  return { score: total, level, flags,
    label: ["No red flags found", "Some red flags", "Suspicious", "Very likely phishing"][level],
    advice: ["Nothing here points to phishing. That is not proof the mail is safe: a message sent from a hacked real account looks clean. If it asks for money, a password or a sudden favour, check with the sender another way.",
      "A few things are unusual. Do not click or open anything until you have checked the points below.",
      "Several signs of phishing. Do not click links, open attachments or reply. If it claims to be from a company you use, go to their site yourself instead.",
      "This has the marks of a phishing mail. Do not click, open or reply. Report it as phishing in your mail app and delete it."][level] };
};

/* ---------- online checks (need a resolver: async (name, type) -> list of strings) ---------- */
async function spfCheck(domain, ip, resolve, st) {
  st = st || { lookups: 0, notes: [] };
  if (++st.lookups > 11) return { result: "permerror", why: "too many lookups" };
  const recs = (await resolve(domain, "TXT")).filter((t) => /^v=spf1(\s|$)/i.test(t));
  if (!recs.length) return { result: "none", why: domain + " publishes no SPF record" };
  if (recs.length > 1) return { result: "permerror", why: domain + " publishes more than one SPF record" };
  const terms = recs[0].split(/\s+/).slice(1).filter(Boolean), verdict = { "+": "pass", "-": "fail", "~": "softfail", "?": "neutral" }; let redirect = "";
  for (const t of terms) {
    const m = /^([+\-~?])?([a-z0-9]+)(?:[:=]([^\/]*))?(?:\/(\d+))?(?:\/\/(\d+))?$/i.exec(t); if (!m) continue;
    const q = verdict[m[1] || "+"], mech = m[2].toLowerCase(), arg = m[3] || "", v6 = ip.includes(":"), bits = v6 ? (m[5] || (mech === "ip6" ? m[4] : undefined)) : m[4];
    if (/%\{/.test(arg)) { st.notes.push("a part of the record uses a macro, which this tool skips"); continue; }
    let hit = false;
    if (mech === "all") hit = true;
    else if (mech === "ip4" || mech === "ip6") hit = ipInCidr(ip, arg, m[4]);
    else if (mech === "a" || mech === "mx") {
      if (++st.lookups > 11) return { result: "permerror", why: "too many lookups" };
      let hosts = [arg || domain];
      if (mech === "mx") hosts = (await resolve(arg || domain, "MX")).map((x) => x.replace(/^\d+\s+/, "").replace(/\.$/, "")).slice(0, 10);
      for (const h of hosts) { const addrs = await resolve(h, v6 ? "AAAA" : "A"); if (addrs.some((a) => ipInCidr(ip, a, bits))) { hit = true; break; } }
    } else if (mech === "include") { const r = await spfCheck(arg, ip, resolve, st); if (r.result === "pass") hit = true; else if (r.result === "permerror") return r; }
    else if (mech === "exists") { if (++st.lookups > 11) return { result: "permerror", why: "too many lookups" }; hit = (await resolve(arg, "A")).length > 0; }
    else if (mech === "redirect") { redirect = arg; continue; }
    else continue;
    if (hit) return { result: q, why: "matched “" + t + "” in the record of " + domain, record: recs[0], notes: st.notes };
  }
  if (redirect) return spfCheck(redirect, ip, resolve, st);
  return { result: "neutral", why: "nothing in the record of " + domain + " matched", record: recs[0], notes: st.notes };
}
PB.spfCheck = spfCheck;

async function dmarcLookup(domain, resolve) {
  for (const d of [...new Set([domain, orgDomain(domain)])]) {
    const recs = (await resolve("_dmarc." + d, "TXT")).filter((t) => /^v=DMARC1/i.test(t));
    if (recs.length) { const tags = {}; recs[0].split(";").forEach((p) => { const i = p.indexOf("="); if (i > 0) tags[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim(); }); return { domain: d, record: recs[0], policy: (d !== domain && tags.sp ? tags.sp : tags.p || "").toLowerCase(), tags }; }
  }
  return null;
}
PB.dmarcLookup = dmarcLookup;

const relaxWsp = (s) => s.replace(/[ \t]+/g, " ");
function canonBody(body, mode) {
  let lines = body.replace(/\r?\n/g, "\r\n").split("\r\n");
  if (mode === "relaxed") lines = lines.map((l) => relaxWsp(l).replace(/ $/, ""));
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines.length ? lines.join("\r\n") + "\r\n" : mode === "relaxed" ? "" : "\r\n";
}
function canonHeader(h, mode) {
  if (mode !== "relaxed") return h.raw;
  const i = h.raw.indexOf(":");
  return h.raw.slice(0, i).trim().toLowerCase() + ":" + relaxWsp(h.raw.slice(i + 1).replace(/\r\n/g, "")).trim();
}
async function dkimVerify(msg, sigHeader, resolve) {
  const subtle = (root.crypto || {}).subtle, tags = {};
  sigHeader.value.split(";").forEach((p) => { const i = p.indexOf("="); if (i > 0) tags[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim(); });
  const out = { domain: (tags.d || "").toLowerCase(), selector: tags.s || "", algorithm: (tags.a || "").toLowerCase() };
  if (!subtle) return Object.assign(out, { result: "unsupported", why: "this browser cannot check signatures" });
  if (!tags.d || !tags.s || !tags.b || !tags.bh || !tags.h) return Object.assign(out, { result: "fail", why: "the signature is incomplete" });
  const am = /^(rsa|ed25519)-(sha256|sha1)$/.exec(out.algorithm); if (!am) return Object.assign(out, { result: "unsupported", why: "unknown signing method " + tags.a });
  const hash = am[2] === "sha256" ? "SHA-256" : "SHA-1", c = (tags.c || "simple/simple").toLowerCase().split("/"), hc = c[0] || "simple", bc = c[1] || "simple";
  let txt; try { txt = await resolve(tags.s + "._domainkey." + tags.d, "TXT"); } catch (e) { return Object.assign(out, { result: "error", why: "the key could not be looked up" }); }
  const rec = txt.find((t) => /(^|;)\s*p=/.test(t)); if (!rec) return Object.assign(out, { result: "nokey", why: "the sender no longer publishes this key (keys are replaced over time)" });
  const kt = {}; rec.split(";").forEach((p) => { const i = p.indexOf("="); if (i > 0) kt[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim(); });
  if (!kt.p) return Object.assign(out, { result: "nokey", why: "the sender has withdrawn this key" });
  let body = canonBody(msg.rawBody, bc), unsigned = 0; if (tags.l && /^\d+$/.test(tags.l)) { unsigned = Math.max(0, body.length - +tags.l); body = body.slice(0, +tags.l); }
  const bh = latin1(new Uint8Array(await subtle.digest(hash, toBytes(body))));
  if (btoa(bh) !== tags.bh.replace(/\s+/g, "")) return Object.assign(out, { result: "fail", why: "the body of the message is not the one that was signed (it was changed, or the saved copy differs from what was sent)" });
  const used = {}, lines = [];
  for (const name of tags.h.split(":").map((x) => x.trim().toLowerCase()).filter(Boolean)) {
    const same = msg.headers.filter((h) => h.lname === name), k = used[name] = (used[name] || 0) + 1, h = same[same.length - k];
    if (h) lines.push(canonHeader(h, hc));
  }
  const own = { raw: sigHeader.raw.replace(/([;:]\s*b\s*=)[^;]*/, "$1") };
  const data = toBytes(lines.map((l) => l + "\r\n").join("") + canonHeader(own, hc)), sig = b64(tags.b);
  try {
    let ok;
    if (am[1] === "rsa") { const key = await subtle.importKey("spki", b64(kt.p), { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]); ok = await subtle.verify("RSASSA-PKCS1-v1_5", key, sig, data); }
    else { const key = await subtle.importKey("raw", b64(kt.p), { name: "Ed25519" }, false, ["verify"]); ok = await subtle.verify("Ed25519", key, sig, new Uint8Array(await subtle.digest(hash, data))); }
    const doubled = ["from", "subject"].filter((n) => msg.headers.filter((h) => h.lname === n).length > 1);
    if (ok && (unsigned || doubled.length)) return Object.assign(out, { result: "partial", why: unsigned ? unsigned + " characters at the end of the message are not covered by the signature, so they may have been added later" : "the mail has more than one " + doubled.join(" and ") + " line, and the signature covers only one of them" });
    return Object.assign(out, ok ? { result: "pass", why: "the signature of " + out.domain + " matches the message", weak: hash === "SHA-1" } : { result: "fail", why: "the signature does not match the signed header lines" });
  } catch (e) { return Object.assign(out, { result: "unsupported", why: "this browser could not use the sender's key (" + (e.message || e.name) + ")" }); }
}
PB.dkimVerify = dkimVerify;

PB.online = async function (msg, analysis, resolve) {
  const f = [], add = (sev, points, title, detail, extra) => f.push(Object.assign({ group: "online", sev, points, title, detail: detail || "", online: true }, extra || {}));
  const from = analysis.from, fromDomain = from.domain; if (!fromDomain) { add("info", 0, "The online checks need a sender address", "This mail has no usable From address."); return f; }
  const safe = async (fn) => { try { return await fn(); } catch (e) { return { error: e.message || String(e) }; } };

  const dm = await safe(() => dmarcLookup(fromDomain, resolve));
  if (dm && dm.error) add("info", 0, "DMARC could not be looked up", dm.error);
  else if (!dm) add("med", 8, "The sender's domain has no DMARC policy", fromDomain + " does not tell mail servers what to do with fakes, so anyone can put it in a From line more easily.", { key: "dmarc-policy" });
  else if (dm.policy === "none") add("low", 3, "The sender's domain only monitors fakes", dm.domain + " publishes DMARC with policy “none”: fakes are reported, not blocked.", { key: "dmarc-policy", evidence: dm.record });
  else if (dm.policy !== "reject" && dm.policy !== "quarantine") add("med", 8, "The sender's DMARC record is broken", dm.domain + " publishes a DMARC record without a usable policy, so mail servers are not told to stop fakes.", { key: "dmarc-policy", evidence: dm.record });
  else add("good", 0, "The sender's domain tells servers to " + (dm.policy === "reject" ? "reject" : "quarantine") + " fakes", dm.domain + " publishes a DMARC policy of “" + dm.policy + "”. A DMARC pass for this domain means more.", { key: "dmarc-policy", evidence: dm.record });

  const envDomain = (msg.returnPath && msg.returnPath.domain) || fromDomain, ip = analysis.route.sendingIp;
  if (!ip) add("info", 0, "SPF could not be re-checked", "The file does not show which server handed the mail over, so there is no address to test.");
  else {
    const s = await safe(() => spfCheck(envDomain, ip, resolve));
    const tail = " Tested: server " + ip + " against the record of " + envDomain + (s && s.why ? " (" + s.why + ")." : ".");
    if (s.error) add("info", 0, "SPF could not be looked up", s.error);
    else if (s.result === "pass") add("good", 0, "SPF passes now" + (orgDomain(envDomain) !== analysis.fromOrg ? ", for " + envDomain : ""), "The sending server is allowed to send for " + envDomain + "." + tail + (orgDomain(envDomain) !== analysis.fromOrg ? " That is not the visible sender's domain, so it says nothing about " + fromDomain + "." : ""), { key: "spf", evidence: s.record });
    else if (s.result === "fail") add("high", 25, "SPF fails now", "The sending server is not allowed to send for " + envDomain + "." + tail, { key: "spf", evidence: s.record });
    else if (s.result === "softfail") add("med", 15, "SPF soft-fails now", "The sending server is probably not allowed to send for " + envDomain + "." + tail, { key: "spf", evidence: s.record });
    else add("low", 5, "SPF gives no answer now (" + s.result + ")", (s.why || "") + "." + tail, { key: "spf", evidence: s.record });
  }

  const sigs = msg.headers.filter((h) => h.lname === "dkim-signature");
  if (!sigs.length) add("low", 6, "The mail carries no DKIM signature", "Most legitimate senders sign their mail.", { key: "dkim" });
  let best = null;
  for (const h of sigs.slice(0, 5)) {
    const r = await safe(() => dkimVerify(msg, h, resolve)); if (r.error) { add("info", 0, "A signature could not be checked", r.error); continue; }
    const aligned = orgDomain(r.domain) === analysis.fromOrg;
    if (r.result === "pass") { if (!best || aligned) best = r; add("good", 0, "DKIM signature of " + r.domain + " verified now", "The body and the signed header lines are unchanged since " + r.domain + " signed them." + (aligned ? "" : " That is not the visible sender's domain (" + fromDomain + "), so it proves nothing about who wrote it.") + (r.weak ? " It uses the old SHA-1 method." : ""), { key: aligned ? "dkim" : undefined }); }
    else if (r.result === "partial") add("med", 15, "DKIM signature of " + r.domain + " covers only part of this mail", r.why + ".", { key: "dkim" });
    else if (r.result === "fail") add("med", 10, "DKIM signature of " + r.domain + " does not verify", r.why + ". Some mail apps change a message slightly when saving it, which also breaks the signature; the result recorded on arrival is more reliable.", { key: "dkim-now" });
    else add("info", 0, "DKIM signature of " + r.domain + " could not be checked", r.why + ".");
  }
  return f;
};

/* ---------- report ---------- */
PB.indicators = function (analysis, hashes) {
  const out = new Set();
  for (const l of analysis.links) { out.add(l.href); if (l.host) out.add(l.host); }
  if (analysis.from.domain) out.add(analysis.from.domain); if (analysis.from.addr) out.add(analysis.from.addr);
  if (analysis.route.sendingIp) out.add(analysis.route.sendingIp);
  for (const h of hashes || []) if (h) out.add(h);
  return [...out];
};
/* The same indicators, each with its kind and where in the mail it was found. */
PB.indicatorRows = function (analysis, hashes) {
  const rows = [], seen = new Set();
  const isIp = (s) => ip4ToInt(s) !== null || /^\[?[0-9a-f:.]*:[0-9a-f:.]*\]?$/i.test(s);
  const add = (type, value, source) => { if (!value || seen.has(value)) return; seen.add(value); rows.push({ type, value, source }); };
  for (const l of analysis.links) { add("url", l.href, "link"); if (l.host) add(isIp(l.host) ? "ip" : "domain", l.host, "link"); }
  add("domain", analysis.from.domain, "sender"); add("email", analysis.from.addr, "sender");
  add("ip", analysis.route.sendingIp, "sending server");
  (hashes || []).forEach((h, i) => add("sha256", h, "attachment" + (analysis.attachments[i] ? " " + analysis.attachments[i].name : "")));
  return rows;
};
PB.indicatorsCsv = function (rows) {
  // quoted throughout; a leading = + - @ gets an apostrophe so a spreadsheet never runs it as a formula
  const cell = (s) => '"' + String(s).replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""') + '"';
  return ["type,value,source"].concat(rows.map((r) => [r.type, r.value, r.source].map(cell).join(","))).join("\r\n") + "\r\n";
};

PB._ = { latin1, toBytes, canonBody, canonHeader, parseRoute, extractLinks, checkAttachment, brandIn, ip6ToBig };
if (typeof module !== "undefined" && module.exports) module.exports = PB; else root.PB = PB;
})(typeof globalThis !== "undefined" ? globalThis : this);
