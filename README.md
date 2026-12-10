<img src="docs/logo.svg" width="96" alt="PhishBasket logo: a fish in a mail envelope">

# PhishBasket

Check a saved email for signs of phishing, in your browser. The email never leaves the page.

![A saved email goes in, checks run on this computer, and a score with a list of red flags comes out](docs/overview.svg)

PhishBasket is **one file**: `phishbasket.html`. There is nothing to install. You save a suspicious email as a file, drop it on the page, and get a score from 0 to 100 with every reason explained: a forged sender, links that go somewhere else, risky attachments, QR codes, pressure in the wording.

![PhishBasket when it opens: the overview graphic and the offline switch](docs/start-dark.png)

![The result for the built-in made-up example: 100 out of 100, with each red flag explained](docs/result-dark.png)

![An ordinary mail: no red flags found, and the reminder that this is not proof it is safe](docs/clean-dark.png)

## How to use it

1. Download `phishbasket.html` (or download this whole project as a ZIP and unpack it).
2. Double-click `phishbasket.html`. It opens in your browser.
3. Save the suspicious email as a file. The page shows the steps for Gmail, Outlook, Apple Mail, Thunderbird and Yahoo Mail. Forwarding the email is not enough, because forwarding throws away the hidden lines that show where it came from.
4. Drop the file on the page, or press **Choose a file**. You can also paste the raw message or only its headers.
5. Read the result. **Try a made-up example** shows what a phishing mail looks like without needing one of your own.

You can save the result as a text report or as JSON, and save the links, addresses and file fingerprints as a plain list (IOCLens accepts it). The same indicators can be copied to the clipboard in one click, or saved as a CSV file with their kind (URL, domain, IP, email, SHA-256) and where in the mail they were found.

## What it checks

| Area | Examples |
|---|---|
| Sender | The name says one company and the address another; look-alike addresses (`paypa1`, added words, letters from another alphabet); replies going elsewhere; fake "RE:" subjects |
| Checks on arrival | The SPF, DKIM and DMARC results recorded when the mail arrived. A "passed" that the sender could have written is shown as unverified |
| Links | The text shows one address and the link goes to another; bare number addresses; the `@` trick; link shorteners; a known name put in front of someone else's address; forms |
| Attachments | Files that can run programs, double endings (`.pdf.html`), Office files with macros, password-locked archives, a program hiding under another name |
| QR codes | Pictures are scanned for QR codes, and the address inside goes through the link checks |
| Wording | Pressure to act fast, requests to sign in or confirm details, requests for money (English only) |
| Route | The servers the mail passed through, and which one handed it to your provider |

## Offline and online

When the page opens it is **offline**: the checks make no connection, and everything above works. A copy opened from a website is first downloaded from that web server, which sees your visit; for a sensitive email, download the file and open it from your own computer.

There is one switch, off every time the page opens. With it on, and only when you press **Run the online checks**, the page asks a public DNS service (Cloudflare or Google, your choice) for the mail records the sender's domain publishes. It then checks whether the sending server is allowed to send for that domain (SPF), whether the mail's signature still verifies (DKIM), and whether the domain tells mail servers to reject fakes (DMARC).

Only domain names are sent, never the email. The page lists every name it asked for, and the browser blocks the page from connecting anywhere except those two DNS services. Two things to know: the DNS service sees your IP address, and some of the names are chosen by whoever wrote the mail, so a targeted sender can learn that it was checked, and possibly by whom.

## Read this before you rely on it

- **"No red flags found" does not mean safe.** A phishing mail sent from a hacked real account passes every technical check. If a mail asks for money, a password or a sudden favour, confirm with the sender another way.
- **A high score does not prove fraud.** Badly set up newsletters trip some of the same wires. The reasons matter more than the number.
- Do not open attachments to see what they are. PhishBasket reads them without opening them.
- Outlook `.msg` files are not supported yet. Save as `.eml`, or paste the headers.
- Browser extensions can read any page you open. For a sensitive email, use a private window with extensions switched off.
- This is version 0.1. It has automated tests but has not had an independent security review.

What has been tested: Chrome on Windows, opened by double-click, by an automated test (`tests/browser.js`), including the online checks through both DNS services. Firefox, Safari and phones have not been tested yet. Emails saved by real mail apps have not been tested yet either: the tests use made-up messages.

## Check that your copy is genuine

`phishbasket.html.sha256` holds the fingerprint of the official page. To check your copy on Windows:

```
certutil -hashfile phishbasket.html SHA256
```

On macOS or Linux: `shasum -a 256 phishbasket.html`. The result must match the fingerprint file.

## For developers

The page is assembled from the files in `src/`:

```
python build.py                       # writes phishbasket.html and its fingerprint
node --test tests/core.test.js        # the checks themselves
npm install --no-save playwright-core
node tests/browser.js                 # the page, opened from disk in Chrome (--offline skips the live DNS part)
```

`tests/make_samples.py` writes the sample emails in `tests/samples` (it needs `dkimpy` and `segno`). Every name in them ends in `.example` and every address is from a range reserved for documentation. The DKIM test verifies a signature made by dkimpy, a separate program, so the signing and the checking code are independent.

## About

The page has an **About Phish Basket** section at the bottom. Open it for the technical details: what the tool is, why it is useful, when to use it and when not to, how it works, and its limits.

## Credits

- [jsQR](https://github.com/cozmo/jsQR) by Cosmo Wolfe, Apache License 2.0, for reading QR codes. Its licence is in `src/vendor/` and inside the page.

## Licence

MIT, see [LICENSE](LICENSE).
