#!/usr/bin/env python3
"""Writes the made-up sample emails in tests/samples. Developers only.

    pip install dkimpy segno
    python tests/make_samples.py

Every name ends in .example and every address is from a range reserved for documentation.
PayPal is named only as the kind of company a phishing mail pretends to be.
"""
import base64, io, pathlib, subprocess, tempfile
import dkim, segno

OUT = pathlib.Path(__file__).parent / "samples"
OUT.mkdir(exist_ok=True)
crlf = lambda s: s.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")

qr = io.BytesIO(); segno.make("http://198.51.100.23/pay/confirm", error="m").save(qr, kind="png", scale=6, border=4)
QR_B64 = "\n".join(base64.b64encode(qr.getvalue()).decode()[i:i + 76] for i in range(0, 4000, 76)).strip()
HTML_ATT = base64.b64encode(b"<html><body><form action='http://203.0.113.50/collect'><input name='user'><input type='password' name='pass'></form></body></html>").decode()

PHISH = f"""Return-Path: <bounce@mailer-7731.example>
Received: from mx.yourmail.example (mx.yourmail.example [192.0.2.10])
\tby inbox.yourmail.example with ESMTPS id abc123
\tfor <you@yourmail.example>; Mon, 30 Nov 2026 09:14:42 +0000
Received: from host-88.mailer-7731.example (host-88.mailer-7731.example [203.0.113.88])
\tby mx.yourmail.example with ESMTP id xyz789; Mon, 30 Nov 2026 09:14:40 +0000
Authentication-Results: mx.yourmail.example;
\tspf=softfail (mx.yourmail.example: domain of transitioning bounce@mailer-7731.example does not designate 203.0.113.88 as permitted sender) smtp.mailfrom=bounce@mailer-7731.example;
\tdkim=none;
\tdmarc=fail (p=NONE sp=NONE dis=NONE) header.from=paypa1-secure.example
From: "PayPal Security" <service@paypa1-secure.example>
Reply-To: account-team@helpdesk-mail.example
To: undisclosed-recipients:;
Subject: =?UTF-8?Q?Urgent=3A_your_account_will_be_suspended?=
Date: Mon, 30 Nov 2026 09:14:38 +0000
Message-ID: <20261130091438.7731@mailer-7731.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="=_outer"

--=_outer
Content-Type: multipart/alternative; boundary="=_alt"

--=_alt
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

Dear customer,

We noticed unusual activity on your account. Your account will be suspended=
 within 24 hours unless you verify your account.

Sign in here: http://paypal.com.account-check.example/signin

Scan the code in the attachment to confirm your payment details.

--=_alt
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

<html><body style=3D"font-family:Arial">
<p>Dear customer,</p>
<p>We noticed <b>unusual activity</b> on your account. Your account will be=
 suspended within 24 hours unless you verify your account.</p>
<p><a href=3D"http://203.0.113.50/paypal/signin?id=3D7731">https://www.payp=
al.com/signin</a></p>
<p>Or use this link: <a href=3D"https://bit.ly/3xAmPlE">Restore access</a><=
/p>
<p>Scan the code in the attachment to confirm your payment details.</p>
<img src=3D"http://track.mailer-7731.example/o.gif?u=3D7731" width=3D"1" he=
ight=3D"1">
</body></html>

--=_alt--

--=_outer
Content-Type: text/html; name="Invoice_7731.pdf.html"
Content-Disposition: attachment; filename="Invoice_7731.pdf.html"
Content-Transfer-Encoding: base64

{HTML_ATT}

--=_outer
Content-Type: image/png; name="confirm.png"
Content-Disposition: attachment; filename="confirm.png"
Content-Transfer-Encoding: base64

{QR_B64}

--=_outer--
"""

HAM_BODY = """Hello Sam,

Here are the minutes from Thursday's meeting. The next one is on the 14th
at ten in the usual room.

Agenda and notes: https://docs.riverside-club.example/minutes/2026-11

See you there,
Dana
"""
HAM_HEAD = """From: Dana Lopez <dana@riverside-club.example>
To: Sam Carter <sam@yourmail.example>
Subject: Minutes from Thursday
Date: Fri, 27 Nov 2026 16:02:11 +0000
Message-ID: <minutes-2026-11@riverside-club.example>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
"""

def main():
    (OUT / "phish.eml").write_bytes(crlf(PHISH))
    with tempfile.TemporaryDirectory() as d:
        key = pathlib.Path(d) / "k.pem"
        subprocess.run(["openssl", "genrsa", "-traditional", "-out", str(key), "2048"], check=True, capture_output=True)
        pub = subprocess.run(["openssl", "rsa", "-in", str(key), "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        msg = crlf(HAM_HEAD + "\n" + HAM_BODY)
        pem = key.read_bytes().replace(bytes([13, 10]), bytes([10]))      # dkimpy wants plain line ends
        sig = dkim.sign(msg, b"sel1", b"riverside-club.example", pem,
                        canonicalize=(b"relaxed", b"relaxed"), include_headers=[b"from", b"to", b"subject", b"date", b"message-id"])
    (OUT / "dkim-key.txt").write_text("v=DKIM1; k=rsa; p=" + base64.b64encode(pub).decode() + "\n", encoding="utf-8", newline="\n")
    arrival = crlf("""Return-Path: <dana@riverside-club.example>
Received: from out.riverside-club.example (out.riverside-club.example [198.51.100.7])
\tby mx.yourmail.example with ESMTPS id ham001; Fri, 27 Nov 2026 16:02:14 +0000
Authentication-Results: mx.yourmail.example;
\tspf=pass (mx.yourmail.example: domain of dana@riverside-club.example designates 198.51.100.7 as permitted sender) smtp.mailfrom=dana@riverside-club.example;
\tdkim=pass header.i=@riverside-club.example header.s=sel1;
\tdmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=riverside-club.example
""")
    (OUT / "ham.eml").write_bytes(arrival + sig + msg)
    print("wrote", ", ".join(sorted(p.name for p in OUT.iterdir())))

if __name__ == "__main__":
    main()
