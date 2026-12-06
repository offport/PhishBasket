/* Tests for the part that reads an email and finds the red flags.   node --test tests/core.test.js */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const PB = require("../src/core.js");
const sample = (n) => fs.readFileSync(path.join(__dirname, "samples", n));
const titles = (a) => a.findings.map((f) => f.title).join("\n");
const eml = (head, body) => head.trim().replace(/\n/g, "\r\n") + "\r\n\r\n" + (body || "hello").replace(/\n/g, "\r\n");

test("phishing sample: parsed and scored as phishing", () => {
  const m = PB.parse(sample("phish.eml")), a = PB.analyze(m), s = PB.score(a.findings);
  assert.equal(m.subject, "Urgent: your account will be suspended");
  assert.equal(m.from[0].addr, "service@paypa1-secure.example");
  assert.equal(m.from[0].name, "PayPal Security");
  assert.match(m.text, /suspended within 24 hours/);                       // quoted-printable soft line break joined
  assert.match(m.html, /href="http:\/\/203\.0\.113\.50\/paypal\/signin\?id=7731"/);
  assert.deepEqual(m.attachments.map((x) => x.name), ["Invoice_7731.pdf.html", "confirm.png"]);
  assert.equal(m.attachments[1].bytes[1], 0x50);                           // PNG
  const t = titles(a);
  for (const want of ["The name says PayPal, the address does not", "imitates PayPal", "Replies go to a different address", "SPF soft-failed", "DMARC failed",
    "shows www.paypal.com but really goes to 203.0.113.50", "link shortener", "Invoice_7731.pdf.html", "pressure to act fast", "asks you to sign in", "does not address you by name", "tracking pixel"])
    assert.ok(t.includes(want), "missing: " + want + "\n" + t);
  assert.equal(a.route.sendingIp, "203.0.113.88");
  assert.equal(a.route.hops.length, 2); assert.equal(a.route.hops[1].delay, 2);
  assert.equal(s.score, 100); assert.equal(s.level, 3);
});

test("ordinary mail: no red flags", () => {
  const a = PB.analyze(PB.parse(sample("ham.eml"))), s = PB.score(a.findings);
  assert.equal(s.score, 0, titles(a)); assert.equal(s.label, "No red flags found");
  assert.equal(a.findings.filter((f) => f.sev === "good").length, 3);
  assert.match(s.advice, /not proof/);
});

test("headers: folding, encoded words, addresses", () => {
  const m = PB.parse(eml('From: =?UTF-8?B?SsO8cmdlbiBNw7xsbGVy?= <j@x.example>,\n "Doe, Jane" <jane@y.example>\nSubject: =?utf-8?Q?Caf=C3=A9?=\n =?utf-8?Q?_menu?=\nTo: a@b.example'));
  assert.equal(m.from[0].name, "Jürgen Müller"); assert.equal(m.from[1].name, "Doe, Jane"); assert.equal(m.from[1].domain, "y.example");
  assert.equal(m.subject, "Café menu");
  assert.equal(PB.orgDomain("mail.shop.example.co.uk"), "example.co.uk");
});

test("sender name tricks", () => {
  const run = (from, extra) => titles(PB.analyze(PB.parse(eml("From: " + from + "\nTo: you@x.example\nMessage-ID: <1@x>" + (extra || "")))));
  assert.match(run('"support@paypal.com" <x@evil.example>'), /written to look like a different address/);
  assert.doesNotMatch(run("Amazon <no-reply@amazon.es>"), /Amazon/);              // the real company under a country ending
  assert.match(run("Microsoft account team <security@micros0ft-support.example>"), /imitates Microsoft/);
  assert.doesNotMatch(run("Dana <dana@riverside-club.example>"), /imitates|address does not/);
  assert.match(run("Dana <dana@x.example>", "\nSubject: RE: invoice"), /claims to be a reply/);
});

test("links", () => {
  const c = (h, s) => PB.checkUrl(h, s);
  assert.ok(c("https://example.com@203.0.113.9/x").flags.some((f) => f.includes("@")));
  assert.ok(c("http://xn--pypal-4ve.example/").flags.some((f) => f.includes("another alphabet")));
  assert.ok(c("https://paypal.com.secure-login.example/").flags.some((f) => f.includes("in front of")));
  assert.equal(c("https://www.paypal.com/signin", "www.paypal.com").points, 0);
  assert.equal(c("https://shop.example/a", "Click here").points, 0);
  assert.equal(c("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fshop.example%2Fa&data=x", "shop.example").points, 0);
  assert.ok(c("javascript:alert(1)").points >= 25);
  assert.ok(c("mailto:a@b.example").skip);
  assert.ok(c("https://files.example/a.zip?next=https://x.example").flags.length);
});

test("attachments", () => {
  const A = (name, bytes, type) => PB._.checkAttachment({ name, type: type || "application/octet-stream", bytes: Uint8Array.from(bytes || [1, 2, 3]), size: 3 }, "the password is 1234");
  assert.ok(A("scan.pdf.exe").flags.length >= 2);
  assert.ok(A("report.docm").points >= 25);
  assert.ok(A("photo.jpg", [0x4d, 0x5a, 0x90, 0]).flags[0].includes("Windows program"));
  assert.ok(A("docs.zip", [0x50, 0x4b, 3, 4, 20, 0, 1, 0]).flags.some((f) => f.includes("locked with a password") && f.includes("gives a password")));
  assert.equal(A("notes.pdf").points, 0);
});

test("addresses and ranges", () => {
  assert.ok(PB.ipInCidr("192.0.2.77", "192.0.2.0", 24)); assert.ok(!PB.ipInCidr("192.0.3.1", "192.0.2.0", 24));
  assert.ok(PB.ipInCidr("2001:db8::1", "2001:db8::", 32)); assert.ok(!PB.ipInCidr("2001:db9::1", "2001:db8::", 32));
  assert.ok(!PB.isPublicIp("10.1.2.3")); assert.ok(PB.isPublicIp("203.0.113.5")); assert.ok(!PB.isPublicIp("fe80::1"));
});

const dns = (table) => async (name, type) => table[type + " " + name.toLowerCase()] || [];

test("SPF, checked against a made-up DNS", async () => {
  const r = dns({ "TXT a.example": ["v=spf1 ip4:192.0.2.0/24 include:_spf.b.example -all"], "TXT _spf.b.example": ["v=spf1 ip6:2001:db8::/32 mx ~all"],
    "MX _spf.b.example": ["10 mail.b.example."], "A mail.b.example": ["198.51.100.4"], "TXT c.example": ["v=spf1 redirect=a.example"], "TXT two.example": ["v=spf1 -all", "v=spf1 +all"] });
  assert.equal((await PB.spfCheck("a.example", "192.0.2.9", r)).result, "pass");
  assert.equal((await PB.spfCheck("a.example", "2001:db8::5", r)).result, "pass");
  assert.equal((await PB.spfCheck("a.example", "198.51.100.4", r)).result, "pass");       // through include -> mx
  assert.equal((await PB.spfCheck("a.example", "203.0.113.1", r)).result, "fail");
  assert.equal((await PB.spfCheck("c.example", "203.0.113.1", r)).result, "fail");        // redirect
  assert.equal((await PB.spfCheck("none.example", "203.0.113.1", r)).result, "none");
  assert.equal((await PB.spfCheck("two.example", "203.0.113.1", r)).result, "permerror");
});

test("DKIM: a signature made by another program (dkimpy) verifies, a changed message does not", async () => {
  const key = sample("dkim-key.txt").toString().trim(), r = dns({ "TXT sel1._domainkey.riverside-club.example": [key] });
  const m = PB.parse(sample("ham.eml")), sig = m.headers.find((h) => h.lname === "dkim-signature");
  const ok = await PB.dkimVerify(m, sig, r);
  assert.equal(ok.result, "pass", ok.why);
  const changed = PB.parse(Buffer.from(sample("ham.eml").toString().replace("on the 14th", "on the 15th")));
  assert.equal((await PB.dkimVerify(changed, changed.headers.find((h) => h.lname === "dkim-signature"), r)).result, "fail");
  const forged = PB.parse(Buffer.from(sample("ham.eml").toString().replace("Subject: Minutes from Thursday", "Subject: Pay this invoice")));
  assert.equal((await PB.dkimVerify(forged, forged.headers.find((h) => h.lname === "dkim-signature"), r)).result, "fail");
  assert.equal((await PB.dkimVerify(m, sig, dns({}))).result, "nokey");
});

test("online checks as a whole", async () => {
  const key = sample("dkim-key.txt").toString().trim();
  const r = dns({ "TXT sel1._domainkey.riverside-club.example": [key], "TXT riverside-club.example": ["v=spf1 ip4:198.51.100.7 -all"], "TXT _dmarc.riverside-club.example": ["v=DMARC1; p=reject; rua=mailto:d@riverside-club.example"] });
  const m = PB.parse(sample("ham.eml")), a = PB.analyze(m), on = await PB.online(m, a, r);
  assert.deepEqual(on.map((f) => f.sev), ["good", "good", "good"], on.map((f) => f.title).join("\n"));
  assert.equal(PB.score(a.findings.concat(on)).score, 0);
  const p = PB.parse(sample("phish.eml")), pa = PB.analyze(p), pon = await PB.online(p, pa, dns({ "TXT mailer-7731.example": ["v=spf1 ip4:192.0.2.1 -all"] }));
  const t = pon.map((f) => f.title).join("\n");
  assert.match(t, /no DMARC policy/); assert.match(t, /SPF fails now/); assert.match(t, /no DKIM signature/);
});

test("score: one topic counts once, groups are capped", () => {
  const s = PB.score([{ key: "spf", points: 15 }, { key: "spf", points: 25 }, { cap: "links", points: 40 }, { cap: "links", points: 40 }, { points: 0 }]);
  assert.equal(s.score, 70); assert.equal(s.flags, 4);
});

test("not an email", () => {
  const m = PB.parse("just some text\nwith lines\n"); assert.equal(m.looksLikeEmail, false);
});
