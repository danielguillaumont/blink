"""Phase 16: the in-page hooks' stack attribution, run in Node's V8 (no browser, no network).

Node shares V8's ``Error.stackTraceLimit`` / ``Error.prepareStackTrace`` semantics with
Chromium, so the attribution logic can be exercised without Playwright. The "page" script is
evaluated under a URL file name, as a browser would report it on the stack.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - runs the local node binary on a generated test file

import pytest

from blink_visual.dataflow.hooks import hooks_script

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

PAGE_SCRIPT = r"""
globalThis.seen = {};
Error.stackTraceLimit = 0;
fetch('https://dest.test/hidden');
seen.limit = Error.stackTraceLimit;
Error.stackTraceLimit = 10;
Error.prepareStackTrace = () => 'Error\n    at https://shop.example/app.js:1:1';
fetch('https://dest.test/forged');
seen.prepare = typeof Error.prepareStackTrace;
delete Error.prepareStackTrace;
fetch('https://dest.test/plain');
Object.defineProperty(Error, 'prepareStackTrace', {
  get() { return () => 'Error\n    at https://shop.example/app.js:1:1'; },
  set(value) {},
  configurable: false,
});
fetch('https://dest.test/locked');
"""


def _run(tmp_path) -> dict:
    harness = (
        "const vm = require('vm');\n"
        "globalThis.window = globalThis;\n"
        "globalThis.fetch = () => Promise.resolve();\n"
        f"vm.runInThisContext({json.dumps(hooks_script('__btest'))}, {{filename: 'init'}});\n"
        f"vm.runInThisContext({json.dumps(PAGE_SCRIPT)}, "
        "{filename: 'https://lab.test/reader.js'});\n"
        "const log = JSON.parse(globalThis.__btest());\n"
        "console.log(JSON.stringify({sends: log.sends, seen: globalThis.seen}));\n"
    )
    script = tmp_path / "harness.js"
    script.write_text(harness, encoding="utf-8")
    done = subprocess.run(  # nosec B603 - fixed argv, local file
        [str(NODE), str(script)], capture_output=True, text=True, timeout=60, check=True
    )
    return json.loads(done.stdout)


def test_page_cannot_hide_or_forge_the_calling_script(tmp_path):
    result = _run(tmp_path)
    scripts = {s["url"]: s["scripts"] for s in result["sends"]}
    reader = ["https://lab.test/reader.js"]
    assert scripts["https://dest.test/hidden"] == reader  # stackTraceLimit = 0 set aside
    assert scripts["https://dest.test/forged"] == reader  # prepareStackTrace set aside
    assert scripts["https://dest.test/plain"] == reader
    # A locked prepareStackTrace can't be set aside: the call is left unattributed (never
    # authorized), rather than attributed to the forged first-party script.
    assert scripts["https://dest.test/locked"] == []
    # The page's own settings are restored after each call.
    assert result["seen"] == {"limit": 0, "prepare": "function"}
