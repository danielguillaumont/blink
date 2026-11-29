"""Render ``assets/social-preview.png``, the 1280x640 GitHub social preview image.

    python scripts/make_social_preview.py

Uses the Playwright Chromium from the ``[capture]`` extra, so the logo SVG renders exactly as
it does on GitHub. Colours come from ``assets/logo.svg``. Upload the result under the
repository's Settings → General → Social preview.
"""

from __future__ import annotations

import html
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets" / "social-preview.png"

INK, PAPER, LIME, MUTED = "#141414", "#F4F4F2", "#C6F65C", "#BDBDBD"

TAGLINE = "See what changed on your payment page."
SUBLINE = "Self-hosted Magecart / e-skimming monitor with signed PCI DSS 6.4.3 and 11.6.1 evidence."
CAPABILITIES = [
    (
        "Canary data-flow tracing",
        "a test card followed out of the checkout, through base64, hex and WebSockets",
    ),
    ("Script inventory and integrity", "SHA-384 hashes, SRI, approvals, static risk score"),
    (
        "Real-user CSP telemetry",
        "violation reports from customers' browsers, plus cloaking and threat intel",
    ),
    (
        "Tamper-evident evidence",
        "hash-chained, ed25519-signed ledger, reports and forensic bundles",
    ),
]
FOOTER = "github.com/danielguillaumont/blink  ·  Python · Playwright · FastAPI · Docker  ·  MIT"


def page() -> str:
    logo = (ROOT / "assets" / "logo.svg").read_text(encoding="utf-8")
    items = "".join(
        f"<li><b>{html.escape(name)}</b><span>{html.escape(detail)}</span></li>"
        for name, detail in CAPABILITIES
    )
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
html, body {{ width: 1280px; height: 640px; background: {INK}; overflow: hidden; }}
body {{ font-family: "Segoe UI", Arial, Helvetica, sans-serif; color: {PAPER};
        padding: 56px 72px; position: relative; }}
.logo svg {{ width: 390px; height: 130px; display: block; margin-left: -14px; }}
h1 {{ font-size: 50px; font-weight: 800; letter-spacing: -1.5px; margin-top: 26px; }}
h1 em {{ font-style: normal; color: {LIME}; }}
p.sub {{ font-size: 23px; color: {MUTED}; margin-top: 10px; }}
ul {{ list-style: none; margin-top: 34px; display: grid; grid-template-columns: 1fr 1fr;
      gap: 20px 48px; }}
li {{ padding-left: 26px; position: relative; font-size: 19px; line-height: 1.35; }}
li::before {{ content: ""; position: absolute; left: 0; top: 8px; width: 12px; height: 12px;
              border-radius: 50%; background: {LIME}; }}
li b {{ display: block; font-size: 21px; color: {PAPER}; }}
li span {{ color: {MUTED}; }}
footer {{ position: absolute; left: 72px; right: 72px; bottom: 40px; font-size: 18px;
          color: {MUTED}; border-top: 1px solid #2c2c2c; padding-top: 16px; }}
</style></head><body>
<div class="logo">{logo}</div>
<h1>{html.escape(TAGLINE[:-1])}<em>.</em></h1>
<p class="sub">{html.escape(SUBLINE)}</p>
<ul>{items}</ul>
<footer>{html.escape(FOOTER)}</footer>
</body></html>"""


def main() -> None:
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        tab = browser.new_page(viewport={"width": 1280, "height": 640}, device_scale_factor=1)
        tab.set_content(page())
        tab.screenshot(path=str(OUT), full_page=False)
        browser.close()
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
