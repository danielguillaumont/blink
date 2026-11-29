"""Library provenance: published file hashes from jsDelivr, and what a script URL claims to be."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from posixpath import basename
from urllib.parse import quote, unquote, urlsplit

from .db import IntelDB
from .fetch import Fetcher, IntelFetchError

MAX_FILE_BYTES = 5 * 1024 * 1024
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs")
_VERSION = r"v?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)"
_STABLE = re.compile(r"^\d+\.\d+\.\d+$")


@dataclass(frozen=True)
class Claim:
    """What a script's URL says it is: ``library`` and, when present, ``version``.

    ``source`` is ``path`` when a CDN-style path names the package (``/npm/jquery@3.7.1/``,
    ``/jquery@3.7.1/``, ``/ajax/libs/jquery/3.7.1/``) and ``filename`` when only the file name
    does (``jquery-3.7.1.min.js``). A file name is weaker evidence: self-hosted copies are often
    re-minified or rebuilt under the upstream name.
    """

    library: str
    version: str | None
    source: str = "path"


def published_versions(fetcher: Fetcher, base: str, library: str, limit: int) -> list[str]:
    """The newest ``limit`` stable versions, newest first (the jsDelivr API order)."""
    data = fetcher.get_json(f"{base}/packages/npm/{quote(library, safe='@/')}")
    raw = data.get("versions", []) if isinstance(data, dict) else []
    versions = []
    for item in raw:
        value = item.get("version") if isinstance(item, dict) else item
        if isinstance(value, str) and _STABLE.match(value):
            versions.append(value)
    return versions[:limit]


def version_files(fetcher: Fetcher, base: str, library: str, version: str) -> list[tuple[str, str]]:
    """``(path, sha256-base64)`` for every script file in one published version."""
    spec = quote(f"{library}@{version}", safe="@/")
    data = fetcher.get_json(f"{base}/packages/npm/{spec}?structure=flat")
    files = data.get("files", []) if isinstance(data, dict) else []
    out = []
    for item in files:
        if not isinstance(item, dict):
            continue
        name, digest, size = item.get("name"), item.get("hash"), item.get("size", 0)
        if (
            isinstance(name, str)
            and isinstance(digest, str)
            and name.endswith(SCRIPT_SUFFIXES)
            and isinstance(size, int)
            and size <= MAX_FILE_BYTES
        ):
            out.append((name, digest))
    return out


def update_libraries(
    intel: IntelDB,
    fetcher: Fetcher,
    base: str,
    libraries: Iterable[tuple[str, int]],
    errors: list[str],
) -> tuple[int, int]:
    """Fingerprint new versions. Published versions never change, so cached ones are skipped.

    Returns ``(versions added, files added)``.
    """
    added_versions = added_files = 0
    for library, limit in libraries:
        try:
            versions = published_versions(fetcher, base, library, limit)
        except IntelFetchError as exc:
            errors.append(f"libraries: {library}: {exc}")
            continue
        for version in versions:
            if intel.has_version(library, version):
                continue
            try:
                files = version_files(fetcher, base, library, version)
            except IntelFetchError as exc:
                errors.append(f"libraries: {library}@{version}: {exc}")
                continue
            added_files += intel.add_version(library, version, files)
            added_versions += 1
    return added_versions, added_files


def claimed_library(url: str, libraries: Iterable[str]) -> Claim | None:
    """The library (and version) a script URL names, for the libraries Blink fingerprints.

    Recognises ``/npm/jquery@3.7.1/...`` (jsDelivr), ``/jquery@3.7.1/...`` (unpkg),
    ``/ajax/libs/jquery/3.7.1/...`` (cdnjs), ``jquery-3.7.1.min.js`` (code.jquery.com and
    self-hosted copies) and a bare ``jquery.min.js``.
    """
    try:
        path = unquote(urlsplit(url).path).lower()
    except ValueError:
        return None
    segments = [s for s in path.split("/") if s]
    if not segments:
        return None
    filename = basename(path)
    for library in sorted(set(libraries), key=len, reverse=True):
        name = library.lower()
        short = name.rsplit("/", 1)[-1]
        for i, segment in enumerate(segments[:-1]):
            if segment.startswith(f"{short}@"):
                scoped = name.startswith("@") and i > 0 and segments[i - 1] == name.split("/")[0]
                if not name.startswith("@") or scoped:
                    version = segment.split("@", 1)[1]
                    return Claim(library, version if re.fullmatch(_VERSION, version) else None)
            if segment == short and i + 1 < len(segments) - 1:
                nxt = re.fullmatch(_VERSION, segments[i + 1])
                if nxt:
                    return Claim(library, nxt.group(1))
        match = re.fullmatch(
            re.escape(short) + rf"(?:[.-]{_VERSION})?(?:\.slim)?(?:\.min)?(?:\.(?:umd|production))*"
            r"\.m?js",
            filename,
        )
        if match:
            return Claim(library, match.group(1), "filename")
    return None
