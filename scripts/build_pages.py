"""Assemble the GitHub Pages artifact: the showcase at the root, the MkDocs docs under /docs/.

Usage: python scripts/build_pages.py [OUT_DIR]      (default: _site)

1. Copies ``site/`` (the static showcase and its exported data) to ``OUT_DIR``.
2. Builds the docs with ``mkdocs build --strict`` into ``OUT_DIR/docs``.
3. Writes a redirect page at every old docs URL (``/blink/<page>/`` before the docs moved to
   ``/blink/docs/<page>/``) so existing links keep working.

The sample signed report is generated separately by the Pages workflow on ``main``
(``scripts/sample_report.py OUT_DIR/docs/sample-report``).
"""

from __future__ import annotations

import html
import shutil
import subprocess  # nosec B404 - runs mkdocs with a fixed argv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"

REDIRECT = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Moved: {title}</title>
<meta name="robots" content="noindex">
<meta http-equiv="refresh" content="0; url={target}">
<link rel="canonical" href="{target}">
</head>
<body>
<p>This page moved to <a href="{target}">{target}</a>.</p>
</body>
</html>
"""


def build(out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(SITE, out)
    subprocess.run(  # nosec B603 - fixed argv
        [sys.executable, "-m", "mkdocs", "build", "--strict", "--site-dir", str(out / "docs")],
        cwd=ROOT,
        check=True,
    )
    docs = out / "docs"
    reserved = {p.name for p in SITE.iterdir()}
    count = 0
    for page in sorted(docs.rglob("index.html")):
        rel = page.parent.relative_to(docs)
        if not rel.parts or rel.parts[0] in reserved or rel.parts[0] in {"assets", "search"}:
            continue
        old = out / rel / "index.html"
        if old.exists():
            continue
        depth = len(rel.parts)
        target = "../" * depth + "docs/" + "/".join(rel.parts) + "/"
        old.parent.mkdir(parents=True, exist_ok=True)
        old.write_text(
            REDIRECT.format(title=html.escape("/".join(rel.parts)), target=html.escape(target)),
            encoding="utf-8",
        )
        count += 1
    print(f"{out}: showcase + docs, {count} redirect(s) from the old docs URLs")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "_site")
