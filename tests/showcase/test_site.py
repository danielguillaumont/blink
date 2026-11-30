"""The showcase site, as GitHub Pages serves it, in Chromium.

Needs the assembled site (``python scripts/build_pages.py``, which writes ``_site/``) and the
npm dev dependency axe-core (``npm ci``); skipped otherwise. Serves ``_site`` under ``/blink/``
on 127.0.0.1 only. Full-page screenshots at 375, 768 and 1440 px in both themes go to
``build/site-screenshots/`` (a CI artifact).
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from functools import partial
from html.parser import HTMLParser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "_site"
AXE = ROOT / "node_modules" / "axe-core" / "axe.min.js"
SHOTS = ROOT / "build" / "site-screenshots"
PREFIX = "/blink/"
SHOW_BARS = (
    "() => document.querySelectorAll('.fill').forEach(f => f.style.width = f.dataset.width + '%')"
)

pytestmark = [
    pytest.mark.browser,
    pytest.mark.showcase,
    pytest.mark.skipif(
        not (SITE / "index.html").exists() or not (SITE / "docs" / "index.html").exists(),
        reason="the site isn't built; run `python scripts/build_pages.py`",
    ),
]


# -- serving _site under /blink/ like GitHub Pages --------------------------------------
class PagesHandler(SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        parts = urlsplit(path)
        if not parts.path.startswith(PREFIX):
            return str(SITE / "__missing__")
        rel = unquote(parts.path[len(PREFIX) :])
        return str(SITE / rel)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if code == 404 and (SITE / "404.html").exists():
            body = (SITE / "404.html").read_bytes()
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().send_error(code, message, explain)

    def log_message(self, *_args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def base_url() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(PagesHandler, directory=str(SITE)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}{PREFIX}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as pw:
        try:
            chromium = pw.chromium.launch()
        except Exception as exc:  # pragma: no cover - environment without Chromium
            pytest.skip(f"Chromium is not available: {exc}")
        yield chromium
        chromium.close()


@pytest.fixture(scope="module")
def data() -> dict[str, Any]:
    return json.loads((SITE / "data" / "showcase.json").read_text("utf-8"))


class Page:
    """A page plus the console errors and failed requests it produced."""

    def __init__(self, context: Any, url: str) -> None:
        self.page = context.new_page()
        self.errors: list[str] = []
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on(
            "response",
            lambda r: self.errors.append(f"{r.status} {r.url}") if r.status >= 400 else None,
        )
        self.page.goto(url)
        self.page.wait_for_selector("html[data-ready='true']", timeout=15000)


def open_page(browser: Any, base_url: str, **options: Any) -> tuple[Any, Page]:
    context = browser.new_context(**{"viewport": {"width": 1440, "height": 900}, **options})
    return context, Page(context, base_url)


def desktop_findings(data: dict[str, Any], scenario: dict[str, Any], profile: str) -> int:
    return sum(
        1 for f in scenario["findings"] if not f.get("profile") or f["profile_key"] == profile
    )


# -- tests -------------------------------------------------------------------------------
def test_loads_real_data_without_console_errors(browser: Any, base_url: str, data: dict) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        facts = data["facts"]
        assert page.text_content("[data-fact='version']") == facts["version"]
        assert page.text_content("[data-fact='passed']") == f"{facts['passed']:,}"
        assert page.text_content("[data-fact='coverage']") == f"{facts['coverage_percent']:g}%"
        assert "Replayed from a real scan on" in page.text_content("[data-replay]")
        assert page.locator("[data-hero-finding] .finding.sev-critical").count() == 1
        page.mouse.wheel(0, 20000)
        page.wait_for_timeout(300)
        assert p.errors == []
    finally:
        context.close()


def test_every_replay_scenario_plays_and_shows_findings(
    browser: Any, base_url: str, data: dict
) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        for scenario in data["lab"]["scenarios"]:
            name = scenario["name"]
            page.click(f"[data-scenario='{name}']")
            page.wait_for_selector(f"html[data-compare='{name}:desktop']", timeout=10000)
            expected = desktop_findings(data, scenario, "desktop")

            assert (
                page.locator("[data-findings] .finding:not([data-elsewhere])").count() == expected
            ), name
            if expected == 0 and scenario["benign"]:
                assert page.locator("[data-findings] [data-clean]").count() == 1
            elif expected == 0:  # served to the other profile only (cloaking)
                assert desktop_findings(data, scenario, "mobile") > 0, name
                assert page.locator("[data-findings] [data-elsewhere]").count() == 1
            else:
                assert page.locator("[data-findings] .finding:not([hidden])").count() >= 1
            seq = str(scenario["ledger"]["record"]["seq"])
            assert page.locator(f"[data-findings] [data-ledger='{seq}']").count() == 1, name
            loaded = page.eval_on_selector_all(
                "[data-stage] img:not([hidden])",
                "imgs => imgs.filter(i => !i.closest('[hidden]'))"
                ".every(i => i.complete && i.naturalWidth > 0)",
            )
            assert loaded, name
        page.click("[data-profile='mobile']")
        page.wait_for_selector("html[data-compare$=':mobile']")
        assert page.get_attribute("[data-stage]", "data-profile") == "mobile"
        assert p.errors == []
    finally:
        context.close()


def test_the_split_divider_moves_with_keyboard_and_pointer(browser: Any, base_url: str) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        handle = page.locator("[data-stage] .handle")
        handle.focus()
        page.keyboard.press("End")
        assert handle.get_attribute("aria-valuenow") == "100"
        page.keyboard.press("ArrowLeft")
        assert handle.get_attribute("aria-valuenow") == "95"
        pair = page.locator("[data-stage] .pair")
        box = pair.bounding_box()
        pair.click(position={"x": box["width"] * 0.25, "y": box["height"] * 0.8})
        assert int(handle.get_attribute("aria-valuenow")) in range(23, 28)
    finally:
        context.close()


def test_follow_reaches_the_critical_exfiltration_finding(
    browser: Any, base_url: str, data: dict
) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        canary = next(s for s in data["lab"]["scenarios"] if s["name"] == "canary_beacon_base64")
        page.locator("#follow").scroll_into_view_if_needed()
        steps = ["type", "read", "send", "decode", "flag"]
        for step in steps[1:]:
            page.click("[data-step-next]")
            page.wait_for_selector(f"[data-follow-panel][data-step='{step}']")
            if step == "send":
                assert "/collect" in page.text_content("[data-follow-panel] pre")
            if step == "decode":
                assert page.text_content("[data-follow-panel] mark") == canary["canary"]["pan"]
        final = page.locator("[data-final-finding] .finding.sev-critical")
        assert final.count() == 1
        assert "dataflow.exfiltration" in final.text_content()
        assert page.text_content("[data-step-next]").strip() == "Start over"
        # Tabs work from the keyboard too.
        page.focus("#step-tab-flag")
        page.keyboard.press("Home")
        page.wait_for_selector("[data-follow-panel][data-step='type']")
        assert p.errors == []
    finally:
        context.close()


def spot_round(data: dict, name: str) -> dict:
    scenario = next(s for s in data["lab"]["scenarios"] if s["name"] == name)
    return scenario["profiles"]["desktop"]


def current_round(page: Any) -> str:
    return page.evaluate("document.documentElement.getAttribute('data-spot') || ''")


def test_spot_game_with_the_mouse(browser: Any, base_url: str, data: dict) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        target = page.locator("[data-spot-target]")
        target.scroll_into_view_if_needed()
        profile = spot_round(data, "visual_payment_area_changed")
        box = profile["boxes"][0]
        area = target.bounding_box()
        page.mouse.click(
            area["x"] + area["width"] * (box["x"] + box["w"] / 2),
            area["y"] + area["height"] * (box["y"] + box["h"] / 2),
        )
        assert current_round(page) == "visual_payment_area_changed:hit"
        assert "You found it." in page.text_content("[data-spot-result]")
        assert page.locator("[data-spot-target] .change-box").count() == len(profile["boxes"])
        assert page.text_content("[data-spot-score]") == "Score 1"
        page.click("[data-spot-next]")
        page.wait_for_selector("[data-spot-result][hidden]", state="attached")
        page.mouse.click(area["x"] + 5, area["y"] + area["height"] - 5)  # a corner: a miss
        assert current_round(page) == "cdn_domain_changed_owner:miss"
        assert p.errors == []
    finally:
        context.close()


def test_spot_game_with_the_keyboard(browser: Any, base_url: str, data: dict) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        for name in ("visual_payment_area_changed", "cdn_domain_changed_owner"):
            box = spot_round(data, name)["boxes"][0]
            page.focus("[data-spot-target]")
            dx = round(((box["x"] + box["w"] / 2) - 0.5) / 0.025)
            dy = round(((box["y"] + box["h"] / 2) - 0.5) / 0.025)
            for _ in range(abs(dx)):
                page.keyboard.press("ArrowRight" if dx > 0 else "ArrowLeft")
            for _ in range(abs(dy)):
                page.keyboard.press("ArrowDown" if dy > 0 else "ArrowUp")
            page.keyboard.press("Enter")
            assert current_round(page) == f"{name}:hit"
            page.focus("[data-spot-next]")
            page.keyboard.press("Enter")
            page.wait_for_selector("[data-spot-result][hidden]", state="attached")
        # The last round has no visible change: "I see no difference" is the right answer.
        page.focus("[data-spot-none]")
        page.keyboard.press("Enter")
        assert current_round(page) == "canary_beacon_base64:hit"
        assert page.text_content("[data-spot-score]") == "Score 3"
        assert "Play again (3/3)" in page.text_content("[data-spot-next]")
        assert p.errors == []
    finally:
        context.close()


def test_theme_toggle_blinks_and_persists(browser: Any, base_url: str) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        assert page.get_attribute("html", "data-theme") == "light"
        page.click("[data-theme-toggle]")
        assert page.get_attribute("html", "data-last-transition") == "blink"
        page.wait_for_selector("html[data-theme='dark']", state="attached")
        assert page.get_attribute("[data-theme-toggle]", "aria-label") == "Switch to light theme"
        bg = page.evaluate("getComputedStyle(document.body).backgroundColor")
        assert bg == "rgb(17, 17, 16)"
        page.reload()
        page.wait_for_selector("html[data-ready='true']")
        assert page.get_attribute("html", "data-theme") == "dark"
        page.click("[data-theme-toggle]")
        page.wait_for_selector("html[data-theme='light']", state="attached")
        assert p.errors == []
    finally:
        context.close()


def test_reduced_motion_crossfades_instead_of_blinking(browser: Any, base_url: str) -> None:
    context, p = open_page(browser, base_url, reduced_motion="reduce")
    try:
        page = p.page
        assert page.get_attribute("html", "data-motion") == "reduce"
        page.click("[data-scenario='csp_removed']")
        page.wait_for_selector("html[data-compare='csp_removed:desktop']")
        assert page.get_attribute("html", "data-last-transition") == "fade"
        assert page.locator(".lids.closing, .lids.opening").count() == 0
        page.click("[data-step-next]")
        page.wait_for_selector("[data-follow-panel][data-step='read']")
        assert page.get_attribute("html", "data-last-transition") == "fade"
        page.click("[data-theme-toggle]")
        page.wait_for_selector("html[data-theme='dark']", state="attached")
        assert page.get_attribute("html", "data-last-transition") == "fade"
        assert page.locator(".arch .pulse").evaluate("e => getComputedStyle(e).display") == "none"
        assert p.errors == []
    finally:
        context.close()


def test_every_internal_link_and_anchor_resolves(browser: Any, base_url: str) -> None:
    context, p = open_page(browser, base_url)
    try:
        page = p.page
        checked: set[str] = set()
        problems: list[str] = []
        pages = [base_url, base_url + "404.html"]
        for source in pages:
            if source != base_url:
                page.goto(source)
            hrefs = page.eval_on_selector_all("a[href]", "as => as.map(a => a.href)")
            ids = set(page.eval_on_selector_all("[id]", "es => es.map(e => e.id)"))
            for href in hrefs:
                if not href.startswith(base_url.split(PREFIX)[0]):
                    continue  # external: GitHub, PCI SSC
                url, _, fragment = href.partition("#")
                if url == source.split("#")[0] and fragment:
                    if fragment not in ids:
                        problems.append(f"{source}: missing anchor #{fragment}")
                    continue
                if href in checked:
                    continue
                checked.add(href)
                response = context.request.get(url)
                if response.status != 200:
                    problems.append(f"{source}: {href} -> {response.status}")
                    continue
                if fragment and "text/html" in response.headers.get("content-type", ""):
                    target = re.findall(r'id="([^"]+)"', response.text())
                    if fragment not in target:
                        problems.append(f"{source}: {href} has no #{fragment}")
        assert not problems, "\n".join(problems)
        assert len(checked) >= 10
    finally:
        context.close()


def test_old_docs_urls_redirect_into_docs(browser: Any, base_url: str) -> None:
    context = browser.new_context()
    try:
        page = context.new_page()
        page.goto(base_url + "dataflow/")
        page.wait_for_url(re.compile(r"/blink/docs/dataflow/$"))
        assert "Data-flow" in page.title() or "data-flow" in page.title().lower()
    finally:
        context.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_axe_finds_no_serious_or_critical_violations(
    browser: Any, base_url: str, theme: str
) -> None:
    if not AXE.exists():
        pytest.skip("axe-core is not installed; run `npm ci`")
    context, p = open_page(browser, base_url, bypass_csp=True, reduced_motion="reduce")
    try:
        page = p.page
        if theme == "dark":
            page.click("[data-theme-toggle]")
            page.wait_for_selector("html[data-theme='dark']", state="attached")
        # Open the states a visitor reaches: a finding list, the last step, a game answer.
        page.click("[data-scenario='canary_beacon_base64']")
        page.wait_for_selector("html[data-compare='canary_beacon_base64:desktop']")
        for _ in range(4):
            page.click("[data-step-next]")
        page.click("[data-spot-none]")
        page.evaluate(SHOW_BARS)
        page.add_script_tag(path=str(AXE))
        result = page.evaluate(
            """async () => await axe.run(document, {
                runOnly: {type: 'tag',
                          values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice']},
            })"""
        )
        bad = [
            f"{v['id']} ({v['impact']}): {v['help']} -> "
            + "; ".join(n["target"][0] for n in v["nodes"][:5])
            for v in result["violations"]
            if v["impact"] in ("serious", "critical")
        ]
        assert not bad, "\n".join(bad)
    finally:
        context.close()


@pytest.mark.parametrize("width", [375, 768, 1440])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_layout_has_no_horizontal_scroll_and_is_captured(
    browser: Any, base_url: str, width: int, theme: str
) -> None:
    context, p = open_page(
        browser, base_url, viewport={"width": width, "height": 900}, reduced_motion="reduce"
    )
    try:
        page = p.page
        if theme == "dark":
            page.click("[data-theme-toggle]")
            page.wait_for_selector("html[data-theme='dark']", state="attached")
        page.evaluate("() => document.querySelectorAll('img').forEach(i => i.loading = 'eager')")
        for _ in range(0, page.evaluate("document.body.scrollHeight"), 600):
            page.mouse.wheel(0, 600)  # bring every lazy image into view once
        page.wait_for_timeout(300)
        page.evaluate("window.scrollTo(0, 0)")
        page.evaluate(SHOW_BARS)
        page.wait_for_load_state("networkidle")
        overflow = page.evaluate(
            "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
        assert overflow <= 0, f"{overflow}px of horizontal scroll at {width}px"
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"{width}-{theme}.png"), full_page=True)
        assert p.errors == []
    finally:
        context.close()


def test_page_weight_without_screenshots_is_under_2_mb(browser: Any, base_url: str) -> None:
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    sizes: dict[str, int] = {}
    try:
        page = context.new_page()

        def record(response: Any) -> None:
            try:
                sizes[response.url] = len(response.body())
            except Exception:  # redirects have no body
                sizes.setdefault(response.url, 0)

        page.on("response", record)
        page.goto(base_url)
        page.wait_for_selector("html[data-ready='true']")
        page.mouse.wheel(0, 30000)
        page.wait_for_load_state("networkidle")
        weight = sum(size for url, size in sizes.items() if "/data/img/" not in url)
        assert weight < 2 * 1024 * 1024, f"{weight / 1024:.0f} KiB"
        lazy = page.eval_on_selector_all(
            "img[data-spot], img[data-look]", "imgs => imgs.map(i => i.loading)"
        )
        assert all(value == "lazy" for value in lazy)
    finally:
        context.close()


class TagCollector(HTMLParser):
    """Every start tag with its attributes (the parser lower-cases tag and attribute names)."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def test_no_inline_scripts_or_third_party_requests(base_url: str) -> None:
    parser = TagCollector()
    parser.feed((SITE / "index.html").read_text("utf-8"))
    metas = [attrs for tag, attrs in parser.tags if tag == "meta"]
    assert any((m.get("http-equiv") or "").lower() == "content-security-policy" for m in metas)
    scripts = [attrs for tag, attrs in parser.tags if tag == "script"]
    assert scripts and all(s.get("src") for s in scripts), "inline script found"
    for _tag, attrs in parser.tags:
        for name in ("src", "href"):
            url = attrs.get(name) or ""
            if url.startswith(("http://", "https://")):
                host = urlsplit(url).netloc
                assert host in {"github.com", "danielguillaumont.github.io"}, url
    assert urljoin(base_url, "x").startswith("http://127.0.0.1")
