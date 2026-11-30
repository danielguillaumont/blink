"""Build Blink's logo set, icons and social images from the brand geometry and fonts.

Usage: python scripts/build_brand.py

The wordmark is drawn from Space Grotesk's own outlines (``site/fonts/space-grotesk.woff2`` at
weight 700, tracking -0.06em), so the SVGs need no installed font. Writes:

- ``site/brand/``: ``logo.svg`` and ``logo-dark.svg`` (mark + wordmark), ``logo-tagline.svg``
  and ``logo-tagline-dark.svg``, ``mark.svg`` and ``mark-dark.svg``, ``favicon.svg``,
  ``app-icon.svg``, and PNGs rendered with Chromium: ``favicon-32.png``,
  ``apple-touch-icon.png`` (180), ``icon-192.png``, ``icon-512.png``;
- ``site/favicon.ico``; ``site/og-image.png`` (1280x640, from the showcase screenshots);
- copies for the repository and docs: ``assets/logo.svg`` and ``assets/logo-dark.svg`` (the
  README header), ``assets/icon.png``, ``assets/social-preview.png``,
  ``docs/assets/favicon.svg`` (the docs logo) and every SVG in ``docs/assets/brand/``.

Run ``scripts/build_showcase_data.py`` first: the Open Graph image uses its screenshots.
Needs ``fonttools``, ``brotli``, Pillow and Playwright's Chromium.
"""

from __future__ import annotations

import html
import io
import json
import shutil
from pathlib import Path

from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
BRAND = SITE / "brand"
WORK = ROOT / "build" / "brand"

CANVAS = "#F4F4F2"
CARBON = "#141414"
LIME = "#C6F65C"
PINK = "#FF527B"
GREY = "#6B6B66"

# The mark: an almond outline, a lime iris and a vertical slit cut through both.
MARK_W, MARK_H = 64, 40
ALMOND = "M4 20 Q32 -8 60 20 Q32 48 4 20Z"
IRIS = (32, 20, 9)
SLIT = (30.5, 3.0)  # x, width
OG_SCENARIO = "overlay_form_added"


def load_font(name: str, weight: int) -> TTFont:
    font = TTFont(SITE / "fonts" / name)
    font = instancer.instantiateVariableFont(font, {"wght": weight})
    buffer = io.BytesIO()
    font.flavor = None
    font.save(buffer)
    buffer.seek(0)
    return TTFont(buffer)


def text_paths(
    font: TTFont, text: str, size: float, x: float, baseline: float, tracking_em: float = 0.0
) -> tuple[list[tuple[str, str]], float, tuple[float, float]]:
    """SVG path data per character, the advance width and the ink's vertical extent."""
    glyphs = font.getGlyphSet()
    cmap = font.getBestCmap()
    upm = font["head"].unitsPerEm
    scale = size / upm
    cursor = 0.0
    out: list[tuple[str, str]] = []
    top, bottom = float("inf"), float("-inf")
    for char in text:
        glyph = glyphs[cmap[ord(char)]]
        pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.2f}".rstrip("0").rstrip("."))
        transform = (scale, 0, 0, -scale, x + cursor * scale, baseline)
        glyph.draw(TransformPen(pen, transform))
        bounds = BoundsPen(glyphs)
        glyph.draw(TransformPen(bounds, transform))
        if bounds.bounds:
            top = min(top, bounds.bounds[1])
            bottom = max(bottom, bounds.bounds[3])
        out.append((char, pen.getCommands()))
        cursor += glyph.width + tracking_em * upm
    advance = (cursor - tracking_em * upm) * scale
    return out, advance, (top, bottom)


def mark_group(x: float, y: float, height: float, outline: str, uid: str) -> str:
    """The mark scaled to ``height``, placed at (x, y), with the slit as a mask."""
    s = height / MARK_H
    cx, cy, r = IRIS
    slit_x, slit_w = SLIT
    return (
        f'<defs><mask id="slit-{uid}" maskUnits="userSpaceOnUse" x="-8" y="-12" '
        f'width="{MARK_W + 16}" height="{MARK_H + 24}">'
        f'<rect x="-8" y="-12" width="{MARK_W + 16}" height="{MARK_H + 24}" fill="#fff"/>'
        f'<rect x="{slit_x}" y="-12" width="{slit_w}" height="{MARK_H + 24}" fill="#000"/>'
        f"</mask></defs>"
        f'<g transform="translate({x:.2f} {y:.2f}) scale({s:.4f})">'
        f'<g class="eye" mask="url(#slit-{uid})">'
        f'<path d="{ALMOND}" fill="none" stroke="{outline}" stroke-width="3.6" '
        f'stroke-linejoin="round"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{LIME}"/>'
        f"</g></g>"
    )


def svg(width: float, height: float, body: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0f} {height:.0f}" '
        f'width="{width:.0f}" height="{height:.0f}" role="img" aria-label="{title}">'
        f"<title>{title}</title>{body}</svg>\n"
    )


def logo(ink: str, tagline: bool, uid: str) -> str:
    heading = load_font("space-grotesk.woff2", 700)
    size = 96.0
    pad = 8.0
    mark_h = 52.0
    gap = 18.0
    text_x = pad + mark_h * MARK_W / MARK_H + gap
    baseline = 90.0
    paths, advance, (top, bottom) = text_paths(heading, "blink.", size, text_x, baseline, -0.06)
    body = ""
    for char, data in paths:
        body += f'<path d="{data}" fill="{LIME if char == "." else ink}"/>'
    x_height_mid = baseline - size * 0.27
    body = mark_group(pad, x_height_mid - mark_h / 2, mark_h, ink, uid) + body
    width = text_x + advance + pad
    height = bottom + pad
    if tagline:
        sub = load_font("inter.woff2", 500)
        sub_paths, sub_adv, (_t, sub_bottom) = text_paths(
            sub, "See what changed.", 30.0, text_x + 4, bottom + 44, 0.0
        )
        body += "".join(
            f'<path d="{d}" fill="{GREY if ink == CARBON else "#A8A8A2"}"/>' for _c, d in sub_paths
        )
        height = sub_bottom + pad
        width = max(width, text_x + 4 + sub_adv + pad)
    top_cut = min(top, x_height_mid - mark_h / 2) - pad
    return svg(
        width,
        height - top_cut,
        f'<g transform="translate(0 {-top_cut:.2f})">{body}</g>',
        "blink. See what changed." if tagline else "blink.",
    )


def mark(ink: str, uid: str) -> str:
    return svg(MARK_W + 8, MARK_H + 8, mark_group(4, 4, MARK_H, ink, uid), "Blink")


def tile(size: int, radius: float, uid: str) -> str:
    """The mark on a Carbon tile: favicon and app icon."""
    mark_w = size * 0.74
    mark_h = mark_w * MARK_H / MARK_W
    body = f'<rect width="{size}" height="{size}" rx="{radius}" fill="{CARBON}"/>' + mark_group(
        (size - mark_w) / 2, (size - mark_h) / 2, mark_h, CANVAS, uid
    )
    return svg(size, size, body, "Blink")


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def og_html(screens: dict[str, str], finding: dict[str, str], size: tuple[int, int]) -> str:
    """The 1280x640 social card: the logo, the pitch and a real before/after pair, cropped to
    the checkout's order summary and payment form (the same crop on both sides)."""
    fonts = (SITE / "fonts").as_uri()
    logo_svg = (BRAND / "logo-tagline.svg").read_text("utf-8")
    crop_w, crop_h = min(size[0], 960), min(size[1], 450)
    pair_w = 640
    pair_h = round(pair_w * crop_h / crop_w)
    img_w = round(pair_w * size[0] / crop_w)
    css = f"""
@font-face {{ font-family: Inter; src: url({fonts}/inter.woff2); font-weight: 400 700; }}
@font-face {{ font-family: Mono; src: url({fonts}/jetbrains-mono.woff2); font-weight: 400 700; }}
html, body {{ margin: 0; }}
body {{ width: 1280px; height: 640px; background: {CANVAS}; color: {CARBON};
  font-family: Inter; position: relative; overflow: hidden;
  background-image: linear-gradient(#1414140d 1px, transparent 1px),
    linear-gradient(90deg, #1414140d 1px, transparent 1px); background-size: 40px 40px; }}
.left {{ position: absolute; left: 72px; top: 132px; width: 470px; }}
.left svg {{ width: 430px; height: auto; display: block; }}
.pitch {{ margin-top: 34px; font-size: 26px; line-height: 1.38; color: #3a3a37; }}
.meta {{ position: absolute; left: 72px; bottom: 58px; font: 500 17px Mono; color: {GREY}; }}
.pair {{ position: absolute; right: 56px; top: 110px; width: {pair_w}px; height: {pair_h}px;
  border: 1px solid #14141433; border-radius: 10px; overflow: hidden; background: #fff; }}
.pair img {{ position: absolute; left: 0; top: 0; width: {img_w}px; height: auto; }}
.after {{ clip-path: inset(0 0 0 {pair_w // 2}px); }}
.overlay {{ mix-blend-mode: multiply; }}
.divider {{ position: absolute; top: 0; bottom: 0; left: {pair_w // 2 - 1}px; width: 2px;
  background: {CARBON}; }}
.knob {{ position: absolute; left: {pair_w // 2 - 18}px; top: {pair_h // 2 - 18}px; width: 32px;
  height: 32px; border-radius: 50%; background: {CARBON}; border: 2px solid {CANVAS}; }}
.tag {{ position: absolute; bottom: 12px; font: 600 14px Mono;
  padding: 5px 9px; border-radius: 6px; }}
.tag.b {{ left: 12px; background: {CARBON}; color: {CANVAS}; }}
.tag.a {{ right: 12px; background: #fff; color: {CARBON}; border: 1px solid #14141455; }}
.finding {{ position: absolute; right: 56px; top: {110 + pair_h + 22}px; width: {pair_w - 34}px;
  background: #fff; border: 1px solid #14141426; border-left: 5px solid {PINK};
  border-radius: 10px; padding: 14px 16px; font-size: 19px; line-height: 1.35; }}
.finding b {{ font: 700 13px Mono; letter-spacing: .06em; background: {PINK}; padding: 3px 7px;
  border-radius: 4px; margin-right: 8px; vertical-align: 2px; }}
.finding span {{ display: block; margin-top: 6px; font: 500 14px Mono; color: {GREY}; }}
"""
    return (
        f'<!doctype html><html><head><meta charset="utf-8"><style>{css}</style></head><body>'
        f'<div class="left">{logo_svg}<div class="pitch">A self-hosted monitor that catches '
        "payment-page skimmers and proves it to your auditor.</div></div>"
        '<div class="meta">PCI DSS 6.4.3 · 11.6.1 · open source</div>'
        f'<div class="pair"><img src="{screens["before"]}" alt="">'
        f'<img class="after" src="{screens["after"]}" alt="">'
        f'<img class="after overlay" src="{screens["overlay"]}" alt="">'
        '<div class="divider"></div><div class="knob"></div>'
        '<span class="tag b">baseline</span><span class="tag a">tonight</span></div>'
        f'<div class="finding"><b>{html.escape(finding["severity"].upper())}</b>'
        f"{html.escape(finding['title'])}"
        f"<span>{html.escape(finding['rule_id'])} · replayed from a real lab scan</span></div>"
        "</body></html>"
    )


def render_pngs() -> None:
    from PIL import Image
    from playwright.sync_api import sync_playwright

    WORK.mkdir(parents=True, exist_ok=True)
    data_dir = SITE / "data"
    showcase = json.loads((data_dir / "showcase.json").read_text("utf-8"))
    scenario = next(s for s in showcase["lab"]["scenarios"] if s["name"] == OG_SCENARIO)
    profile = scenario["profiles"]["desktop"]
    ranks = ["info", "low", "medium", "high", "critical"]
    top = max(
        (f for f in scenario["findings"] if f["profile_key"] == "desktop"),
        key=lambda f: ranks.index(f["severity"]),
    )
    page_html = WORK / "og.html"
    page_html.write_text(
        og_html(
            {
                "before": (data_dir / profile["baseline_image"]).as_uri(),
                "after": (data_dir / profile["image"]).as_uri(),
                "overlay": (data_dir / profile["overlay"]).as_uri(),
            },
            top,
            (profile["size"][0], profile["size"][1]),
        ),
        encoding="utf-8",
    )
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 640})
        page.goto(page_html.as_uri())
        page.wait_for_load_state("networkidle")
        page.evaluate("document.fonts.ready")
        page.screenshot(path=str(SITE / "og-image.png"))
        for name, size in (
            ("favicon-32.png", 32),
            ("apple-touch-icon.png", 180),
            ("icon-192.png", 192),
            ("icon-512.png", 512),
        ):
            source = "favicon.svg" if size <= 32 else "app-icon.svg"
            page.set_viewport_size({"width": size, "height": size})
            page.set_content(
                "<html><head><style>html,body{margin:0;background:transparent}"
                "svg{width:100vw;height:100vh;display:block}</style></head><body>"
                + (BRAND / source).read_text("utf-8")
                + "</body></html>"
            )
            page.screenshot(path=str(BRAND / name), omit_background=True)
        browser.close()
    with Image.open(BRAND / "icon-192.png") as icon:
        icon.save(SITE / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
    with Image.open(SITE / "og-image.png") as og:
        og.convert("RGB").save(SITE / "og-image.png", optimize=True)


def main() -> None:
    BRAND.mkdir(parents=True, exist_ok=True)
    write(BRAND / "logo.svg", logo(CARBON, False, "l"))
    write(BRAND / "logo-dark.svg", logo(CANVAS, False, "ld"))
    write(BRAND / "logo-tagline.svg", logo(CARBON, True, "t"))
    write(BRAND / "logo-tagline-dark.svg", logo(CANVAS, True, "td"))
    write(BRAND / "mark.svg", mark(CARBON, "m"))
    write(BRAND / "mark-dark.svg", mark(CANVAS, "md"))
    write(BRAND / "favicon.svg", tile(64, 14, "f"))
    write(BRAND / "app-icon.svg", tile(512, 112, "a"))
    render_pngs()
    copies = {
        BRAND / "logo-tagline.svg": ROOT / "assets" / "logo.svg",
        BRAND / "logo-tagline-dark.svg": ROOT / "assets" / "logo-dark.svg",
        BRAND / "icon-192.png": ROOT / "assets" / "icon.png",
        SITE / "og-image.png": ROOT / "assets" / "social-preview.png",
        BRAND / "favicon.svg": ROOT / "docs" / "assets" / "favicon.svg",
    }
    for source, target in copies.items():
        shutil.copy2(source, target)
    docs_brand = ROOT / "docs" / "assets" / "brand"
    docs_brand.mkdir(parents=True, exist_ok=True)
    for svg_file in BRAND.glob("*.svg"):
        shutil.copy2(svg_file, docs_brand / svg_file.name)
    for path in sorted(BRAND.iterdir()):
        print(f"{path.relative_to(ROOT)}: {path.stat().st_size / 1024:.1f} KiB")


if __name__ == "__main__":
    main()
