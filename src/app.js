/* Phish Basket page: takes the file, runs the checks in core.js and shows the result. */
(function () {
"use strict";
const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...kids) {                           // text is always set as text, never as HTML
  const n = document.createElement(tag);
  for (const k in attrs || {}) { if (k === "class") n.className = attrs[k]; else if (k === "text") n.textContent = attrs[k]; else n.setAttribute(k, attrs[k]); }
  for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) n.append(c.nodeType ? c : document.createTextNode(String(c)));
  return n;
}
const size = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : n + " bytes";
const plural = (n, one, many) => n + " " + (n === 1 ? one : many || one + "s");
const hex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
const MAX = 40 * 1048576;

/* ---- dark and light ---- */
const root = document.documentElement;
try { if (localStorage.getItem("pb-mode") === "light") root.dataset.mode = "light"; } catch (e) {}
$("mode").addEventListener("click", () => {
  const light = root.dataset.mode !== "light"; if (light) root.dataset.mode = "light"; else delete root.dataset.mode;
  try { localStorage.setItem("pb-mode", light ? "light" : "dark"); } catch (e) {}
});

/* ---- the online switch: off every time the page opens ---- */
let online = false; const asked = [], TYPES = { A: 1, AAAA: 28, MX: 15, TXT: 16 }, cache = new Map();
function showNet() {
  $("net").setAttribute("aria-pressed", String(online)); $("net-label").textContent = online ? "Online checks on" : "Offline";
  $("net-box").classList.toggle("on", online); $("net-opts").hidden = !online;
  $("net-text").textContent = online
    ? "Online checks are on. When you press “Run the online checks”, this page asks a public DNS service for mail records. Only domain names are sent, never the email. The DNS service sees your IP address. The names come from the email, so a sender could choose ones that show them it was checked, or by whom."
    : "The checks run without any connection. Switch this on if you also want the sender's domain checked live (SPF, DKIM, DMARC). Only domain names would be sent, never the email; the DNS service would see your IP address, and the sender of a targeted mail could learn that it was checked.";
  $("online-run").disabled = !online || !state;
  $("online-text").textContent = online ? "Check the sender's domain live: is the sending server allowed, does the signature still verify, and does the domain protect itself against fakes?"
    : "More can be checked with the online switch at the top of the page: whether the sending server is allowed, whether the signature verifies, and whether the domain protects itself against fakes.";
}
$("net").addEventListener("click", () => { online = !online; showNet(); });
$("dns").addEventListener("change", () => cache.clear());      // a different service answers afresh

async function resolve(name, type) {
  if (!online) throw new Error("the online checks are switched off");
  name = String(name).toLowerCase().replace(/\.$/, ""); const key = type + " " + name; if (cache.has(key)) return cache.get(key);
  if (!/^[a-z0-9_.-]{1,253}$/.test(name)) return [];
  const base = $("dns").value === "google" ? "https://dns.google/resolve" : "https://cloudflare-dns.com/dns-query";
  asked.push(name + " (" + type + ")");
  let res;
  try { res = await fetch(base + "?name=" + encodeURIComponent(name) + "&type=" + type, { headers: { accept: "application/dns-json" }, cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }); }
  catch (e) { throw new Error("the DNS service could not be reached (no connection, or the browser blocked it)"); }
  if (!res.ok) throw new Error("the DNS service answered with an error (" + res.status + ")");
  const j = await res.json();
  const out = (j.Answer || []).filter((a) => a.type === TYPES[type]).map((a) => type === "TXT" ? String(a.data).replace(/^"|"$/g, "").replace(/"\s*"/g, "") : String(a.data));
  cache.set(key, out); return out;
}

/* ---- reading the file ---- */
let state = null;
function fail(text) { $("read-err").textContent = text; $("read-err").hidden = !text; }
async function check(bytes, name) {
  fail("");
  state = null; $("result").hidden = true; $("online-status").textContent = ""; $("save-status").textContent = ""; showNet();     // never leave an older verdict beside a new file
  if (bytes.length > MAX) return fail("This file is " + size(bytes.length) + ". Phish Basket reads emails up to 40 MB.");
  if (bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) return fail("This is an Outlook .msg file, which this version cannot read yet. Open the mailbox in a browser and download the email as .eml (see Outlook under step 1), or paste the Internet headers.");
  let msg; try { msg = PB.parse(bytes); } catch (e) { return fail("This file could not be read as an email (" + (e.message || e) + ")."); }
  if (!msg.looksLikeEmail) return fail("This does not look like a saved email: it has no From, Subject, Date or Received line. Save the original message as described in step 1.");
  let analysis; try { analysis = PB.analyze(msg); } catch (e) { return fail("This email could not be checked (" + (e.message || e) + "). Treat it with suspicion."); }
  state = { msg, analysis, name: name || "pasted text", size: bytes.length, extra: [], onlineFindings: [], hashes: [] };
  $("file-name").textContent = state.name;
  render();
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  await Promise.all([fingerprints(), qrCodes()]);
  render();
}
async function fingerprints() {
  if (!(window.crypto && crypto.subtle)) return;
  const st = state;
  for (let i = 0; i < st.msg.attachments.length; i++) { try { st.hashes[i] = hex(await crypto.subtle.digest("SHA-256", st.msg.attachments[i].bytes)); } catch (e) {} }
}
async function qrCodes() {                                   // a QR code is a link the mail filter could not read
  const st = state; if (typeof jsQR !== "function" || typeof createImageBitmap !== "function") return;
  for (const a of st.msg.attachments) {
    if (!/^image\/(png|jpe?g|gif|webp|bmp)$/.test(a.type) || a.size > 12 * 1048576) continue;
    try {
      const bmp = await createImageBitmap(new Blob([a.bytes], { type: a.type })), k = Math.min(1, 1400 / Math.max(bmp.width, bmp.height));
      const c = document.createElement("canvas"); c.width = Math.max(1, Math.round(bmp.width * k)); c.height = Math.max(1, Math.round(bmp.height * k));
      const g = c.getContext("2d", { willReadFrequently: true }); g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height); g.drawImage(bmp, 0, 0, c.width, c.height);
      const hit = jsQR(g.getImageData(0, 0, c.width, c.height).data, c.width, c.height);
      if (!hit || !hit.data) continue;
      const data = hit.data.trim(), isUrl = /^(https?:\/\/|www\.)/i.test(data), u = isUrl ? PB.checkUrl(data, "") : null, where = a.name || "a picture";
      if (u && !u.skip) { u.kind = "QR code"; st.analysis.links.push(u); }
      st.extra.push({ group: "links", sev: u && u.points >= 15 ? "high" : "med", points: 12 + (u ? u.points : 0), cap: "links",
        title: "A QR code in “" + where + "” " + (isUrl ? "leads to " + (u.host || data) : "holds hidden text"),
        detail: "QR codes are put in emails so that the link is opened on a phone, where mail filters and this computer's protection do not see it." + (u && u.flags.length ? " The address " + u.flags.join("; ") + "." : ""), evidence: data.slice(0, 300) });
    } catch (e) { /* not a picture the browser can read */ }
  }
}

/* ---- showing the result ---- */
const GROUPS = [["sender", "Who it claims to be from"], ["auth", "Did the sender pass the checks on arrival?"], ["online", "Checked online just now"], ["links", "Links"], ["attachments", "Attachments"], ["content", "Wording and content"], ["route", "Route"]];
const SEV = { high: "red flag", med: "warning", low: "minor", info: "note", good: "good sign" }, ORDER = { high: 0, med: 1, low: 2, good: 3, info: 4 };
function all() { return state.analysis.findings.concat(state.extra, state.onlineFindings); }
function render() {
  const st = state, a = st.analysis, m = st.msg, f = all(), s = PB.score(f);
  $("result").hidden = false; $("verdict").className = "verdict lv" + s.level;
  $("score").textContent = s.score; $("label").textContent = s.label; $("advice").textContent = s.advice; $("meter").style.width = s.score + "%";
  $("result-side").textContent = plural(s.flags, "red flag") + " · " + plural(f.filter((x) => x.sev === "good").length, "good sign");
  const who = (x) => x ? [x.name ? el("span", { text: x.name + " " }) : null, el("span", { class: x.name ? "dim" : "", text: x.name ? "<" + x.addr + ">" : x.addr })] : "—";
  const facts = [["From", who(m.from[0])], m.replyTo[0] ? ["Replies go to", who(m.replyTo[0])] : null, ["To", m.to.length ? m.to.slice(0, 4).map((x) => x.addr).join(", ") + (m.to.length > 4 ? " and " + (m.to.length - 4) + " more" : "") : "not shown"],
    ["Subject", m.subject || "(none)"], ["Date", m.date || "(none)"], a.route.sendingIp ? ["Sent from", a.route.sendingIp + " (the server that handed it to your mail provider)"] : null, ["File", st.name + " · " + size(st.size)]];
  $("facts").replaceChildren(...facts.filter(Boolean).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", {}, v)]));

  $("findings").replaceChildren(...GROUPS.map(([id, title]) => {
    const list = f.filter((x) => x.group === id).sort((x, y) => ORDER[x.sev] - ORDER[y.sev] || y.points - x.points); if (!list.length) return null;
    return el("div", { class: "group" }, el("h2", { class: "sub" }, title, el("small", { text: plural(list.filter((x) => x.points > 0).length, "red flag") })),
      list.map((x) => el("div", { class: "find " + x.sev }, el("b", { text: x.title }), el("span", { class: "pts", text: SEV[x.sev] + (x.points ? " · +" + x.points : "") }),
        x.detail ? el("p", { text: x.detail }) : null, x.evidence ? el("code", { text: x.evidence }) : null)));
  }).filter(Boolean));
  if (!f.some((x) => x.points > 0)) $("findings").prepend(el("div", { class: "note ok" }, "Nothing in this mail tripped a check. Remember that this is not proof it is safe."));

  $("links-box").hidden = !a.links.length; $("links-count").textContent = plural(a.links.length, "link") + ", " + a.links.filter((l) => l.points > 0).length + " with problems";
  $("links").replaceChildren(...a.links.slice().sort((x, y) => y.points - x.points).slice(0, 200).map((l) => el("tr", {},
    el("td", { class: l.points ? "bad" : "" }, l.host || l.href.slice(0, 60), el("div", { class: "dim", text: l.href.length > 160 ? l.href.slice(0, 160) + "…" : l.href }), l.via ? el("div", { class: "dim", text: "(behind a safe-link wrapper of " + l.via + ")" }) : null),
    el("td", { text: l.kind === "form" ? "a form" : l.kind === "QR code" ? "a QR code" : l.shown || "(a picture or no text)" }),
    el("td", { class: l.points ? "bad" : "dim", text: l.flags.length ? l.flags.join("; ") : "none found" }))));

  $("atts-box").hidden = !a.attachments.length; $("atts-count").textContent = plural(a.attachments.length, "file");
  $("atts").replaceChildren(...a.attachments.map((x, i) => el("tr", {}, el("td", { class: x.points ? "bad" : "", text: x.name }), el("td", { class: "nw", text: x.type + (x.inline ? " (shown in the mail)" : "") }), el("td", { class: "nw", text: size(x.size) }),
    el("td", { class: x.points ? "bad" : "dim", text: x.flags.length ? x.flags.join("; ") : "none found" }), el("td", { class: "mono-s", text: st.hashes[i] || "…" }))));

  const hops = a.route.hops; $("route-box").hidden = !hops.length;
  $("route").replaceChildren(...hops.map((h, i) => el("tr", {}, el("td", { text: i + 1 }), el("td", { text: h.from || "—" }), el("td", { text: h.by || "—" }), el("td", { class: "nw" + (h.ip && h.ip === a.route.sendingIp ? " bad" : ""), text: h.ip || "—" }),
    el("td", { class: "nw", text: h.time ? new Date(h.time).toISOString().replace("T", " ").replace(".000Z", " UTC") : "—" }), el("td", { class: "nw", text: h.delay === null || h.delay === undefined ? "" : h.delay < 0 ? "clock differs" : h.delay < 90 ? h.delay + " s" : Math.round(h.delay / 60) + " min" }))));

  $("view").replaceChildren(...safeView(m.bodyText), ...(m.plainText ? [el("div", { class: "dim", text: "\n— the mail also carries this plain-text version, which differs —\n" }), ...safeView(m.plainText)] : []));
  $("raw").textContent = m.headers.map((h) => h.raw.replace(/\r\n/g, "\n")).join("\n");
  $("online-log").hidden = !asked.length; $("online-log").textContent = asked.length ? "Names looked up so far: " + [...new Set(asked)].join(", ") : "";
  showNet();
}
function safeView(text) {                                    // plain text, with the pressure phrases marked and addresses underlined
  if (!text.trim()) return [el("span", { class: "dim", text: "(the message has no text)" })];
  text = text.slice(0, 60000); const spans = [];
  for (const [, , , list] of PB.PHRASES) for (const re of list) { const g = new RegExp(re.source, "gi"); let m; while ((m = g.exec(text))) { spans.push([m.index, m.index + m[0].length, "mark"]); if (!m[0].length) g.lastIndex++; } }
  const ure = /\bhttps?:\/\/[^\s<>"')\]]+/gi; let m; while ((m = ure.exec(text))) spans.push([m.index, m.index + m[0].length, "u"]);
  spans.sort((x, y) => x[0] - y[0] || y[1] - x[1]);
  const out = []; let at = 0;
  for (const [a, b, tag] of spans) { if (a < at) continue; if (a > at) out.push(text.slice(at, a)); out.push(el(tag, { text: text.slice(a, b) })); at = b; }
  if (at < text.length) out.push(text.slice(at));
  return out;
}

/* ---- online checks ---- */
$("online-run").addEventListener("click", async () => {
  const st = state; if (!st || !online) return;
  $("online-run").disabled = true; $("online-status").textContent = "Asking the DNS service…";
  try { st.onlineFindings = await PB.online(st.msg, st.analysis, resolve); $("online-status").textContent = "Done."; }
  catch (e) { $("online-status").textContent = "The online checks could not run: " + (e.message || e); }
  if (state === st) render();
});

/* ---- saving ---- */
function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type: type || "text/plain;charset=utf-8" })), a = el("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 4000);
}
const stem = () => (state.name || "email").replace(/\.[^.]+$/, "").replace(/[^\w.-]+/g, "_").slice(0, 60) || "email";
function reportText() {
  const st = state, a = st.analysis, m = st.msg, f = all(), s = PB.score(f), L = [], o = PB.oneLine;
  L.push("Phish Basket report", "==================", "", "Result:  " + s.score + " out of 100 - " + s.label, s.advice, "",
    "From:    " + (m.from[0] ? o((m.from[0].name ? m.from[0].name + " " : "") + "<" + m.from[0].addr + ">") : "-"));
  if (m.replyTo[0]) L.push("Replies: " + o(m.replyTo[0].addr));
  L.push("Subject: " + (o(m.subject) || "-"), "Date:    " + (o(m.date) || "-"), "File:    " + o(st.name) + " (" + size(st.size) + ")", "Checked: " + new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC" + (st.onlineFindings.length ? ", including online checks" : ", offline"), "");
  for (const [id, title] of GROUPS) {
    const list = f.filter((x) => x.group === id); if (!list.length) continue;
    L.push(title, "-".repeat(title.length));
    for (const x of list) { L.push("[" + SEV[x.sev] + (x.points ? " +" + x.points : "") + "] " + o(x.title)); if (x.detail) L.push("    " + o(x.detail)); if (x.evidence) L.push("    > " + o(x.evidence)); }
    L.push("");
  }
  if (a.links.length) { L.push("Links", "-----"); for (const l of a.links) L.push(o(l.href) + (l.flags.length ? "\r\n    " + o(l.flags.join("; ")) : "")); L.push(""); }
  if (a.attachments.length) { L.push("Attachments", "-----------"); a.attachments.forEach((x, i) => L.push(o(x.name + "  " + x.type) + "  " + size(x.size) + (st.hashes[i] ? "\r\n    sha256 " + st.hashes[i] : "") + (x.flags.length ? "\r\n    " + o(x.flags.join("; ")) : ""))); L.push(""); }
  L.push("A result of “no red flags” is not proof that a mail is safe.", "Made by Phish Basket " + VERSION + ", in the browser. The email was not sent anywhere.");
  return L.join("\r\n");
}
$("save-report").addEventListener("click", () => download("phishbasket-" + stem() + ".txt", reportText()));
$("save-iocs").addEventListener("click", () => download("indicators-" + stem() + ".txt", PB.indicators(state.analysis, state.hashes).map(PB.oneLine).join("\r\n") + "\r\n"));
$("save-iocs-csv").addEventListener("click", () => download("indicators-" + stem() + ".csv", PB.indicatorsCsv(PB.indicatorRows(state.analysis, state.hashes)), "text/csv;charset=utf-8"));
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  const t = el("textarea", { readonly: "", style: "position:fixed;top:0;left:0;opacity:0" }); t.value = text;   // older browsers, or the clipboard permission refused
  document.body.append(t); t.select(); let ok = false; try { ok = document.execCommand("copy"); } catch (e) {} t.remove(); return ok;
}
let copyTimer = 0;
$("copy-iocs").addEventListener("click", async () => {
  const list = PB.indicators(state.analysis, state.hashes), ok = list.length && await copyText(list.map(PB.oneLine).join("\r\n") + "\r\n");
  $("save-status").textContent = !list.length ? "This email has no indicators to copy." : ok ? plural(list.length, "indicator") + " copied to the clipboard." : "The browser did not allow copying. Use one of the save buttons instead.";
  clearTimeout(copyTimer); copyTimer = setTimeout(() => { $("save-status").textContent = ""; }, 6000);
});
$("save-json").addEventListener("click", () => {
  const st = state, a = st.analysis, f = all(), s = PB.score(f);
  download("phishbasket-" + stem() + ".json", JSON.stringify({ tool: "Phish Basket " + VERSION, file: st.name, score: s.score, verdict: s.label, from: a.from, subject: st.msg.subject, date: st.msg.date, sendingIp: a.route.sendingIp,
    findings: f.map(({ group, sev, points, title, detail, evidence }) => ({ group, severity: sev, points, title, detail, evidence })),
    links: a.links.map(({ href, host, shown, kind, flags }) => ({ href, host, shown, kind, flags })),
    attachments: a.attachments.map((x, i) => ({ name: x.name, type: x.type, size: x.size, sha256: st.hashes[i] || null, flags: x.flags })),
    route: a.route.hops.map(({ from, by, ip, time }) => ({ from, by, ip, time: time ? new Date(time).toISOString() : null })) }, null, 2), "application/json");
});
$("print").addEventListener("click", () => window.print());
$("again").addEventListener("click", () => { state = null; $("save-status").textContent = ""; $("result").hidden = true; $("file-name").textContent = ""; $("paste").value = ""; fail(""); showNet(); $("step2").scrollIntoView({ behavior: "smooth" }); });

/* ---- getting the file in ---- */
async function take(file) { if (!file) return; try { await check(new Uint8Array(await file.arrayBuffer()), file.name); } catch (e) { fail("Something went wrong while checking this file: " + (e.message || e)); } }
$("pick").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", (e) => { take(e.target.files[0]); e.target.value = ""; });
const drop = $("drop");
["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => take(e.dataTransfer.files[0]));
window.addEventListener("dragover", (e) => e.preventDefault()); window.addEventListener("drop", (e) => e.preventDefault());
$("paste-go").addEventListener("click", () => { const t = $("paste").value; if (!t.trim()) return fail("Paste the raw message or its headers first."); check(new TextEncoder().encode(t.replace(/^\s+/, "")), "pasted text").catch((e) => fail(String(e.message || e))); });
$("sample").addEventListener("click", () => check(Uint8Array.from(atob(SAMPLE_B64), (c) => c.charCodeAt(0)), "made-up example.eml").catch((e) => fail(String(e.message || e))));

window.addEventListener("error", (e) => { $("fatal").hidden = false; $("fatal").textContent = "The page hit an error: " + (e.message || "unknown") + ". Reload it and try again."; });
showNet();
})();
