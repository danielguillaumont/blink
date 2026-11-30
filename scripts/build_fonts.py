"""Subset the showcase site's self-hosted fonts into small woff2 files.

Usage: python scripts/build_fonts.py SOURCE_DIR

SOURCE_DIR holds the variable TTFs and licence files from the Google Fonts repository
(https://github.com/google/fonts, ``ofl/``): ``SpaceGrotesk.ttf``, ``Inter.ttf``,
``JetBrainsMono.ttf`` and ``<Family>-OFL.txt``. All three are licensed under the SIL Open
Font License 1.1 and declare no Reserved Font Name, so subsets may keep their names.

Writes ``site/fonts/*.woff2`` (Latin, Latin-1 and the punctuation and arrows the site uses,
variable weight axis kept, Inter's optical-size axis pinned) and copies the licences to
``site/fonts/LICENSES/``. Needs ``fonttools`` and ``brotli`` (dev only, not a Blink dependency).
"""

from __future__ import annotations

import io
import shutil
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "site" / "fonts"

UNICODES = (
    "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,"
    "U+2074,U+20AC,U+2122,U+2190-2199,U+21B5,U+2212,U+2215,U+2248,U+2260,U+2264-2265,"
    "U+2713,U+2715,U+25CF,U+00D7"
)
FONTS = {
    # source file: (output name, axis limits)
    "SpaceGrotesk.ttf": ("space-grotesk.woff2", {"wght": (400, 700)}),
    "Inter.ttf": ("inter.woff2", {"opsz": 14, "wght": (400, 700)}),
    "JetBrainsMono.ttf": ("jetbrains-mono.woff2", {"wght": (400, 700)}),
}


def build(source: Path) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    licences = OUT / "LICENSES"
    licences.mkdir(exist_ok=True)
    for name, (out_name, limits) in FONTS.items():
        font = TTFont(source / name)
        font = instancer.instantiateVariableFont(font, limits)
        buffer = io.BytesIO()
        font.save(buffer)  # reload: the subsetter needs fully decompiled variation tables
        buffer.seek(0)
        font = TTFont(buffer, lazy=False)
        options = subset.Options()
        options.flavor = "woff2"
        options.layout_features = ["kern", "liga", "calt", "tnum", "zero", "ss01", "cv11"]
        options.name_IDs = ["*"]
        options.notdef_outline = True
        subsetter = subset.Subsetter(options)
        subsetter.populate(unicodes=subset.parse_unicodes(UNICODES))
        subsetter.subset(font)
        target = OUT / out_name
        font.flavor = "woff2"
        font.save(target)
        family = name.removesuffix(".ttf")
        shutil.copy2(source / f"{family}-OFL.txt", licences / f"{family}-OFL.txt")
        print(f"{target.relative_to(ROOT)}: {target.stat().st_size / 1024:.1f} KiB")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    build(Path(sys.argv[1]))
