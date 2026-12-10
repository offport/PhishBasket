/* End-to-end test of phishbasket.html opened from disk (file://) in Chrome.
   Needs playwright-core and an installed Chrome:
       npm install --no-save playwright-core
       node tests/browser.js            (add --shots to retake the README screenshots)
   The online part asks a real DNS service about made-up .example names; pass --offline to skip it. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright-core");

const ROOT = path.join(__dirname, ".."), PAGE = pathToFileURL(path.join(ROOT, "phishbasket.html")).href;
const SHOTS = process.argv.includes("--shots"), OFFLINE = process.argv.includes("--offline");
const sample = (n) => path.join(__dirname, "samples", n);

(async () => {
  const browser = await chromium.launch({ channel: "chrome" });
  const ctx = await browser.newContext({ viewport: { width: 1180, height: 900 }, acceptDownloads: true });
  const page = await ctx.newPage(), errors = [], requests = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("request", (r) => { if (!r.url().startsWith("file:") && !r.url().startsWith("data:") && !r.url().startsWith("blob:")) requests.push(r.url()); });
  await page.goto(PAGE);
  assert.equal(await page.title(), "Phish Basket");
  assert.equal(await page.textContent(".brand span"), "Phish Basket");
  assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector(".brand")).textTransform), "none");   // the name keeps its capitals
  assert.equal(await page.isHidden("#result"), true);
  if (SHOTS) await page.screenshot({ path: path.join(ROOT, "docs", "start-dark.png"), clip: { x: 0, y: 0, width: 1180, height: 760 } });

  // the built-in example: a phishing mail with a QR code in a picture
  await page.click("#sample");
  await page.waitForFunction(() => /QR code/.test(document.getElementById("findings").textContent) && !document.getElementById("atts").textContent.includes("…"));
  assert.equal(await page.textContent("#score"), "100");
  assert.equal(await page.textContent("#label"), "Very likely phishing");
  const found = await page.textContent("#findings");
  for (const want of ["The name says PayPal, the address does not", "imitates PayPal", "DMARC failed", "shows www.paypal.com but really goes to 203.0.113.50",
    "A QR code in “confirm.png” leads to 198.51.100.23", "Invoice_7731.pdf.html", "pressure to act fast"]) assert.ok(found.includes(want), "missing on the page: " + want);
  assert.match(await page.textContent("#atts"), /[0-9a-f]{64}/);
  assert.equal(await page.locator("#view mark").count() > 2, true);
  assert.equal(await page.locator("#view a, #view img").count(), 0);                     // nothing clickable, nothing loaded
  assert.equal(await page.locator("#route tr").count(), 2);
  assert.equal(await page.isDisabled("#online-run"), true);
  if (SHOTS) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.locator("#result").screenshot({ path: path.join(ROOT, "docs", "result-dark.png") });
  }

  // exports
  for (const [btn, re] of [["#save-report", /Phish Basket report[\s\S]*100 out of 100[\s\S]*DMARC failed/], ["#save-iocs", /203\.0\.113\.50[\s\S]*[0-9a-f]{64}/], ["#save-json", /"verdict": "Very likely phishing"/]]) {
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click(btn)]);
    assert.match(fs.readFileSync(await dl.path(), "utf8"), re, btn);
  }

  {
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#save-iocs-csv")]);
    assert.match(dl.suggestedFilename(), /^indicators-.*\.csv$/);
    const csv = fs.readFileSync(await dl.path(), "utf8");
    assert.match(csv, /^type,value,source\r\n/);
    assert.match(csv, /"ip","203\.0\.113\.50","link"/);
    assert.match(csv, /"sha256","[0-9a-f]{64}","attachment /);
    await ctx.grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.click("#copy-iocs");
    await page.waitForFunction(() => /copied to the clipboard/.test(document.getElementById("save-status").textContent));
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    assert.match(clip, /203\.0\.113\.50[\s\S]*[0-9a-f]{64}/);
    assert.equal(clip.trim().split(/\r?\n/).length, csv.trim().split(/\r?\n/).length - 1);   // the same indicators in both
  }

  // an ordinary mail, dropped as a file
  await page.setInputFiles("#file", sample("ham.eml"));
  await page.waitForFunction(() => document.getElementById("score").textContent === "0");
  assert.equal(await page.textContent("#label"), "No red flags found");
  assert.match(await page.textContent("#advice"), /not proof/);
  if (SHOTS) {
    await page.locator("#result").screenshot({ path: path.join(ROOT, "docs", "clean-dark.png") });
  }

  // things that are not emails
  await page.setInputFiles("#file", { name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("shopping list\nmilk\n") });
  await page.waitForFunction(() => !document.getElementById("read-err").hidden);
  assert.match(await page.textContent("#read-err"), /does not look like a saved email/);
  await page.setInputFiles("#file", { name: "mail.msg", mimeType: "application/octet-stream", buffer: Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0]) });
  await page.waitForFunction(() => /\.msg/.test(document.getElementById("read-err").textContent));

  // pasted headers
  await page.click("#paste-box summary");
  await page.fill("#paste", 'From: "support@paypal.com" <x@evil.example>\nTo: you@yourmail.example\nSubject: hello\nMessage-ID: <1@evil.example>\n\nhi');
  await page.click("#paste-go");
  await page.waitForFunction(() => /written to look like a different address/.test(document.getElementById("findings").textContent));

  // a decoded line break in the subject cannot forge lines in the saved report
  await page.fill("#paste", "From: a@b.example\nSubject: =?utf-8?Q?hi=0D=0AResult:_0_out_of_100?=\n\nhi");
  await page.click("#paste-go");
  await page.waitForFunction(() => /hi\s+Result/.test(document.getElementById("facts").textContent));
  { const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#save-report")]);
    assert.equal(fs.readFileSync(await dl.path(), "utf8").split(/\r?\n/).filter((l) => l.startsWith("Result:")).length, 1); }

  // a file that cannot be read leaves no older verdict on screen; an odd Received-SPF line does not crash
  await page.setInputFiles("#file", { name: "odd.eml", mimeType: "message/rfc822", buffer: Buffer.from("From: a@b.example\r\nReceived-SPF: (x) pass\r\n\r\nhi") });
  await page.waitForFunction(() => document.getElementById("file-name").textContent === "odd.eml" && !document.getElementById("result").hidden);
  await page.setInputFiles("#file", { name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("milk\n") });
  await page.waitForFunction(() => !document.getElementById("read-err").hidden);
  assert.equal(await page.isHidden("#result"), true);

  // offline means offline: nothing has gone out so far, and the page's own policy blocks any other address
  assert.deepEqual(requests, [], "the page made a request while offline");
  const blocked = await page.evaluate(() => fetch("https://example.com/").then(() => "allowed", () => "blocked"));
  assert.equal(blocked, "blocked");
  errors.length = 0;                                                                     // the blocked request above logs an error on purpose

  if (!OFFLINE) {
    await page.setInputFiles("#file", sample("ham.eml"));
    await page.waitForFunction(() => document.getElementById("score").textContent === "0");
    await page.click("#net");
    assert.equal(await page.textContent("#net-label"), "Online checks on");
    for (const svc of ["cloudflare", "google"]) {
      await page.selectOption("#dns", svc);
      await page.click("#online-run");
      await page.waitForFunction(() => /Done|could not/.test(document.getElementById("online-status").textContent), null, { timeout: 30000 });
      const status = await page.textContent("#online-status"), text = await page.textContent("#findings");
      assert.equal(status, "Done.", svc + ": " + status);
      assert.match(text, /Checked online just now/);
      assert.match(text, /no DMARC policy/, svc);                                        // the made-up domain publishes nothing
      assert.match(text, /could not be checked|no longer publishes/, svc);
      await page.evaluate(() => 0);
    }
    assert.match(await page.textContent("#online-log"), /_dmarc\.riverside-club\.example \(TXT\)/);
    assert.ok(requests.length > 0 && requests.every((u) => /^https:\/\/(cloudflare-dns\.com|dns\.google)\//.test(u)), "unexpected request: " + requests.join(" "));
    assert.ok(requests.every((u) => !/Minutes|Dana|sam@/i.test(u)), "something other than a domain name was sent");
    console.log("online: " + requests.length + " DNS questions, to the two allowed services only");
  }

  // a narrow screen must not scroll sideways
  await page.setViewportSize({ width: 390, height: 800 });
  await page.click("#sample"); await page.waitForFunction(() => document.getElementById("score").textContent === "100");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "the page scrolls sideways on a phone");

  assert.match(await page.textContent("#licences"), /Apache License[\s\S]*Version 2\.0/);
  await page.goto(pathToFileURL(path.join(ROOT, "index.html")).href);
  await page.waitForURL(/phishbasket\.html$/);
  assert.deepEqual(errors, []);
  await browser.close();
  console.log("browser test passed");
})().catch((e) => { console.error(e); process.exit(1); });
