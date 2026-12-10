#!/usr/bin/env python3
"""Build phishbasket.html from the files in src/.  Developers only: users just open phishbasket.html.

    python build.py
"""
import base64
import hashlib
import html as htmllib
import pathlib
import re

VERSION = "0.1.0"
ROOT = pathlib.Path(__file__).parent
SRC = ROOT / "src"
# The only places the page may ever connect to, and only when the online switch is on.
DNS_SERVICES = "https://cloudflare-dns.com https://dns.google"


def read(name):
    return (SRC / name).read_text(encoding="utf-8").strip("\n")


def main():
    html = read("index.template.html")
    parts = {
        "STYLE": read("style.css"),
        "FIGURE": (ROOT / "docs" / "overview.svg").read_text(encoding="utf-8").replace(' xmlns="http://www.w3.org/2000/svg"', "").strip(),
        "JSQR": read("vendor/jsQR.js"),
        "CORE": read("core.js"),
        "SAMPLE": base64.b64encode((ROOT / "tests" / "samples" / "phish.eml").read_bytes()).decode(),
        "APP": read("app.js"),
        "VERSION": VERSION,
        "LICENSE": htmllib.escape((ROOT / "LICENSE").read_text(encoding="utf-8").strip()),
        "JSQR_LICENSE": htmllib.escape(read("vendor/jsQR-LICENSE.txt")),
    }
    for key, text in parts.items():
        if "</script" in text.lower():
            raise SystemExit(f"{key} contains a closing script tag")
    csp_slot = "{{CSP}}"
    for key, text in parts.items():
        html = html.replace("{{" + key + "}}", text)

    # Allow exactly the scripts in this file, by hash. No request is possible except to the two DNS services.
    hashes = []
    for body in re.findall(r"<script>(.*?)</script>", html, flags=re.S):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        hashes.append(f"'sha256-{digest}'")
    csp = ("default-src 'none'; script-src " + " ".join(hashes) + "; "
           "style-src 'unsafe-inline'; img-src data:; connect-src " + DNS_SERVICES + "; "
           "form-action 'none'; base-uri 'none'")
    html = html.replace(csp_slot, csp)

    out = ROOT / "phishbasket.html"
    data = html.encode("utf-8")
    out.write_bytes(data)                      # bytes, so line endings are identical on every system
    sha = hashlib.sha256(data).hexdigest()
    (ROOT / "phishbasket.html.sha256").write_text(f"{sha}  phishbasket.html\n", encoding="utf-8", newline="\n")
    print(f"phishbasket.html  {len(data):,} bytes  sha256 {sha}")


if __name__ == "__main__":
    main()
