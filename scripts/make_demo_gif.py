"""Record ``assets/canary-demo.gif``, the README's canary story, from a real run against the lab.

    python scripts/make_demo_gif.py            # needs the [capture,server] extras and Chromium

It starts the localhost lab, baselines the clean checkout with data-flow tracing on, switches
the lab to ``canary_beacon_base64`` (an inert CDN script that beacons a constant,
base64-encoded test card number to the lab sink), scans once, and screenshots the dashboard:
the alert, the run's findings and the data-flow diagram. Nothing leaves 127.0.0.1.
"""

from __future__ import annotations

import sys
import tempfile
from io import BytesIO
from pathlib import Path

import yaml
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets" / "canary-demo.gif"
WIDTH = 1000
FRAME_MS = 2600


def _caption(image: Image.Image, text: str) -> Image.Image:
    """``image`` with a dark caption bar on top."""
    font = ImageFont.load_default(size=22)
    bar = 46
    framed = Image.new("RGB", (image.width, image.height + bar), (17, 24, 39))
    framed.paste(image, (0, bar))
    ImageDraw.Draw(framed).text((16, 11), text, fill=(250, 250, 250), font=font)
    return framed


def _terminal(lines: list[str], size: tuple[int, int]) -> Image.Image:
    font = ImageFont.load_default(size=20)
    image = Image.new("RGB", size, (13, 17, 23))
    draw = ImageDraw.Draw(image)
    y = 28
    for line in lines:
        colour = (126, 231, 135) if line.startswith("$") else (230, 237, 243)
        if "critical" in line:
            colour = (255, 123, 114)
        draw.text((28, y), line, fill=colour, font=font)
        y += 32
    return image


def _shot(page, url: str, selector: str | None = None) -> Image.Image:
    page.goto(url)
    page.wait_for_load_state("networkidle")
    if selector:
        page.locator(selector).first.scroll_into_view_if_needed()
    image = Image.open(BytesIO(page.screenshot())).convert("RGB")
    return image.resize((WIDTH, round(image.height * WIDTH / image.width)), Image.LANCZOS)


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from blink_visual.canary import Canary
    from blink_visual.capture.browser import Capturer
    from blink_visual.findings import Severity
    from blink_visual.lab import lab_target
    from blink_visual.lab.server import Lab
    from blink_visual.project import Project
    from blink_visual.scan import establish_baseline, scan
    from blink_visual.server.run import DashboardServer
    from blink_visual.server.security import load_token

    with Lab() as lab, Capturer() as capturer, tempfile.TemporaryDirectory() as tmp:
        target = {**lab_target(lab.checkout_url), "profiles": ["desktop-chrome"]}
        target["dataflow"] = {"enabled": True, "observe_ms": 1500}
        (Path(tmp) / "blink.yaml").write_text(yaml.safe_dump({"targets": [target]}), "utf-8")
        project = Project.load(Path(tmp) / "blink.yaml")
        with project.open_store() as store:
            lab.set_scenario("clean")
            establish_baseline(project, store, project.config.targets[0], capturer)
            canary = Canary.generate()  # this run's test card, given to the lab as the tests do
            capturer.canary_factory = lambda: canary
            lab.set_scenario("canary_beacon_base64", canary=canary.pan)
            try:
                report = scan(project, store, [project.config.targets[0]], capturer)
            finally:
                lab.set_scenario("clean")
        top = sorted(report.findings, key=lambda f: f.severity, reverse=True)
        exfil = next((f for f in top if f.detector == "dataflow"), top[0])
        if exfil.severity < Severity.HIGH:
            raise SystemExit(f"unexpected result: {[f.title for f in top]}")

        frames = [
            _terminal(
                [
                    "$ blink baseline            # clean checkout, data-flow tracing on",
                    "$ blink lab --scenario canary_beacon_base64",
                    "  (a CDN script now beacons a test card, base64-encoded)",
                    "$ blink scan --fail-on high",
                    f"  {exfil.severity.label}  {exfil.detector}.{exfil.change_type}",
                    f"  {exfil.title[:78]}",
                    f"  ...and {len(top) - 1} more finding(s); exit code {report.exit_code}",
                ],
                (WIDTH, 560),
            )
        ]
        with DashboardServer(project) as server:
            context = capturer.browser.new_context(
                viewport={"width": 1280, "height": 760}, service_workers="block"
            )
            page = context.new_page()
            page.goto(f"{server.url}/alerts")
            page.fill("#unlock-token", load_token(project.store_dir))
            page.click("#unlock-form button[type=submit]")
            page.wait_for_selector("html.unlocked")
            frames.append(
                _caption(_shot(page, f"{server.url}/alerts"), "1. A critical alert opens")
            )
            frames.append(
                _caption(
                    _shot(page, f"{server.url}/runs/{report.run_id}"),
                    "2. Findings: the new script, the new destination, the card data",
                )
            )
            frames.append(
                _caption(
                    _shot(page, f"{server.url}/runs/{report.run_id}/dataflow", "svg"),
                    "3. Data flow: which script sent the test card where, and how it was encoded",
                )
            )
            context.close()

    height = max(f.height for f in frames)
    canvas = []
    for frame in frames:
        fill = frame.getpixel((0, frame.height - 1))  # extend the frame's own background
        padded = Image.new("RGB", (WIDTH, height), fill)
        padded.paste(frame, (0, 0))
        canvas.append(padded.quantize(colors=128, method=Image.Quantize.MEDIANCUT))
    OUT.parent.mkdir(exist_ok=True)
    canvas[0].save(
        OUT, save_all=True, append_images=canvas[1:], duration=FRAME_MS, loop=0, optimize=True
    )
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB, {len(canvas)} frames)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
