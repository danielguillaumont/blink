"""YARA matching of script content (``yara-python``, in the ``[capture]`` extra).

Bundled generic rules live in ``blink_visual/rules/yara``. Projects add their own directories
with ``yara.rule_dirs`` in ``blink.yaml``. Matching is in-process on bytes that Blink already
stored; nothing is executed.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from ..errors import ConfigError

MAX_SCAN_BYTES = 5 * 1024 * 1024
SEVERITIES = ("info", "low", "medium", "high", "critical")
_OBFUSCATED = re.compile(r"(?:\b_0x[0-9a-fA-F]{4,})|(?:\\x[0-9a-fA-F]{2})|(?:\batob\s*\()")


@dataclass(frozen=True)
class YaraMatch:
    rule: str
    namespace: str
    meta: dict[str, Any] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    strings: tuple[str, ...] = ()
    """Identifiers of the strings that matched (``$send_a``), never the matched bytes."""

    @property
    def severity(self) -> str:
        value = str(self.meta.get("severity", "high")).lower()
        return value if value in SEVERITIES else "high"


def available() -> bool:
    try:
        import yara  # noqa: F401
    except ImportError:
        return False
    return True


def looks_obfuscated(text: str) -> bool:
    """Cheap pre-check: is deobfuscating before matching likely to help?"""
    return len(_OBFUSCATED.findall(text[:200_000])) >= 3


def bundled_dir() -> Path:
    return Path(str(files("blink_visual") / "rules" / "yara"))


class YaraRules:
    def __init__(self, compiled: Any, sources: tuple[Path, ...]) -> None:
        self._compiled = compiled
        self.sources = sources

    @classmethod
    def load(cls, rule_dirs: Sequence[Path] = (), *, bundled: bool = True) -> YaraRules | None:
        """Compile the bundled rules and every ``*.yar``/``*.yara`` file in ``rule_dirs``.

        ``None`` when yara-python is not installed (YARA matching is then skipped).
        """
        if not available():
            return None
        dirs = ([bundled_dir()] if bundled else []) + [Path(d) for d in rule_dirs]
        paths = []
        for directory in dirs:
            if not directory.is_dir():
                raise ConfigError(
                    f"YARA rule directory not found: {directory}",
                    hint="fix yara.rule_dirs in blink.yaml (paths are relative to the project)",
                )
            paths.extend(sorted(p for p in directory.iterdir() if p.suffix in {".yar", ".yara"}))
        stamp = tuple((str(p), p.stat().st_mtime_ns) for p in paths)
        return _compile(stamp)

    def match(self, data: bytes) -> list[YaraMatch]:
        if not self.sources:
            return []
        found = self._compiled.match(data=data[:MAX_SCAN_BYTES], timeout=10)
        out = []
        for m in found:
            identifiers = sorted({s.identifier for s in getattr(m, "strings", ())})
            out.append(
                YaraMatch(
                    rule=m.rule,
                    namespace=m.namespace,
                    meta=dict(m.meta),
                    tags=tuple(m.tags),
                    strings=tuple(identifiers),
                )
            )
        return sorted(out, key=lambda x: (x.namespace, x.rule))


@lru_cache(maxsize=16)
def _compile(stamp: tuple[tuple[str, int], ...]) -> YaraRules:
    import yara

    paths = tuple(Path(p) for p, _ in stamp)
    if not paths:
        return YaraRules(None, ())
    bundled = bundled_dir()
    filepaths = {}
    for path in paths:
        prefix = "blink" if path.parent == bundled else "user"
        filepaths[f"{prefix}:{path.stem}"] = str(path)
    try:
        compiled = yara.compile(filepaths=filepaths)
    except yara.SyntaxError as exc:
        raise ConfigError(
            f"invalid YARA rule: {exc}", hint="fix the rule file named in the message"
        ) from exc
    return YaraRules(compiled, paths)
