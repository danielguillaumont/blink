"""Auto-learned baselines: derive volatility rules from what differs between N captures.

``blink baseline --learn N`` captures each target/profile N times and learns what changed
*between those captures*. The guardrail: learning masks **values**, never **structure**.

- DOM attribute values and element text that differ on the same element become
  ``volatile_attributes`` / ``volatile_text`` rules (merged into the target's ``normalize``).
  URL attributes (``src``, ``href``, ``action``...) are only learned when the origin and path
  stay the same, as ``volatile_query`` rules for the query values that changed. ``action``,
  ``integrity`` and the URL of a script or frame are never learned.
- Script and request URLs that differ only in query values become ``query_params`` rules.
- Inline scripts that differ only in token-like substrings (nonces, build ids) become
  ``inline_scripts`` templates.
- Pixel regions of the payment-region screenshot that differ become ``visual_masks``.

An element, script, form field, iframe or destination present in some captures but not
others is **never** learned. It is reported as a structural difference instead, so it stays
visible to every detector.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from difflib import SequenceMatcher
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import yaml
from bs4.element import NavigableString, Tag
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .capture.models import RequestRecord, ScriptRecord, Snapshot
from .capture.normalize import VOLATILE, mask_query, parse_html
from .config import NormalizeConfig, VolatileAttribute, VolatileQuery
from .errors import ConfigError, StoreError
from .store import Store

LEARNED_FILENAME = "blink.learned.yaml"
URL_ATTRIBUTES = frozenset({"src", "href", "action", "formaction", "data", "poster"})
NEVER_LEARNED_ATTRIBUTES = frozenset(
    {
        "action",
        "formaction",
        "integrity",
        "crossorigin",
        "type",
        "name",
        "id",
        "class",
        "sandbox",
        "autocomplete",
        "method",
        "target",
        "rel",
        "for",
    }
)
STRUCTURAL_TAGS = frozenset({"script", "iframe", "frame", "form", "object", "embed", "base"})
VOLATILE_SPAN = r"[A-Za-z0-9+/=_\-.:]{1,128}"
MAX_MASK_SHARE = 0.25
MASK_PADDING = 4


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class QueryRule(_Model):
    url: str
    """``scheme://host[:port]/path`` of the URL whose query values change."""
    params: list[str] = Field(min_length=1)


class InlineRule(_Model):
    frame: str
    """The frame URL without its query string."""
    template: str
    """A regex the whole inline script matches; its holes are the volatile tokens."""


class VisualMask(_Model):
    profile: str
    x: int = Field(ge=0)
    y: int = Field(ge=0)
    width: int = Field(gt=0)
    height: int = Field(gt=0)


class LearnedTarget(_Model):
    learned_at: str
    captures: int = Field(ge=2)
    profiles: list[str]
    normalize: NormalizeConfig = Field(default_factory=lambda: NormalizeConfig(strip_attributes=[]))
    query_params: list[QueryRule] = Field(default_factory=list)
    inline_scripts: list[InlineRule] = Field(default_factory=list)
    visual_masks: list[VisualMask] = Field(default_factory=list)
    structural: list[str] = Field(default_factory=list)
    """Differences that were *not* learned because they change structure."""

    @property
    def rule_count(self) -> int:
        n = self.normalize
        return (
            len(n.volatile_attributes)
            + len(n.volatile_text)
            + len(n.volatile_query)
            + len(self.query_params)
            + len(self.inline_scripts)
            + len(self.visual_masks)
        )


class LearnedFile(_Model):
    version: int = 1
    targets: dict[str, LearnedTarget] = Field(default_factory=dict)


def load_learned(path: Path) -> LearnedFile:
    if not path.exists():
        return LearnedFile()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return LearnedFile.model_validate(data)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(
            f"invalid learned rules file {path}: {str(exc).splitlines()[0]}",
            hint="fix or delete it, then run `blink baseline --learn` again",
        ) from None


def save_learned(path: Path, learned: LearnedFile) -> None:
    header = (
        "# Learned by `blink baseline --learn`: values that differed between baseline captures.\n"
        "# Review and commit this file. Learning masks values only, never structure.\n"
    )
    body = yaml.safe_dump(
        learned.model_dump(mode="json", exclude_defaults=False), sort_keys=False, width=100
    )
    path.write_text(header + body, encoding="utf-8")


# -- DOM ------------------------------------------------------------------------------------------


def _key(tag: Tag) -> str:
    parts = [tag.name]
    for name in ("id", "name", "type"):
        value = tag.get(name)
        if isinstance(value, str) and value:
            parts.append(f"[{name}={value}]")
    classes: list[str] = list(tag.get("class") or [])
    if classes:
        parts.append("." + ".".join(sorted(classes)))
    return "".join(parts)


def _css_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def selector_for(tag: Tag) -> str:
    """A CSS selector for ``tag``: the path from its nearest ancestor with an id."""
    parts: list[str] = []
    node: Tag | None = tag
    while isinstance(node, Tag) and node.name != "[document]":
        part = node.name
        node_id = node.get("id")
        if isinstance(node_id, str) and node_id:
            parts.insert(0, f"{part}[id={_css_string(node_id)}]")
            break
        name = node.get("name")
        if isinstance(name, str) and name:
            part += f"[name={_css_string(name)}]"
        elif node.get("class"):
            part += "".join(f".{c}" for c in node.get("class") or [] if re.fullmatch(r"[\w-]+", c))
        parts.insert(0, part)
        node = node.parent
    return " > ".join(parts)


def _elements(html: str) -> list[Tag]:
    soup = parse_html(html)
    return [t for t in soup.find_all(True) if isinstance(t, Tag)]


def _own_text(tag: Tag) -> str:
    return " ".join(s.strip() for s in tag.children if isinstance(s, NavigableString) and s.strip())


def _url_base(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _changed_params(old: str, new: str) -> list[str] | None:
    """Query names whose values differ, or ``None`` if anything but query values differs."""
    if _url_base(old) != _url_base(new):
        return None
    a, b = parse_qsl(urlsplit(old).query, True), parse_qsl(urlsplit(new).query, True)
    if [k for k, _ in a] != [k for k, _ in b]:
        return None
    return [k for (k, v1), (_, v2) in zip(a, b, strict=True) if v1 != v2]


class _DomLearner:
    def __init__(self) -> None:
        self.attributes: dict[str, set[str]] = defaultdict(set)
        self.text: set[str] = set()
        self.query: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.structural: list[str] = []

    def compare(self, first: str, other: str) -> None:
        before, after = _elements(first), _elements(other)
        matcher = SequenceMatcher(
            a=[_key(t) for t in before], b=[_key(t) for t in after], autojunk=False
        )
        for op, a0, a1, b0, b1 in matcher.get_opcodes():
            if op != "equal":
                for tag in [*before[a0:a1], *after[b0:b1]]:
                    self.structural.append(f"element {selector_for(tag)} added or removed")
                continue
            for old, new in zip(before[a0:a1], after[b0:b1], strict=True):
                self._element(old, new)

    def _element(self, old: Tag, new: Tag) -> None:
        selector = selector_for(new)
        for name in sorted(set(old.attrs) | set(new.attrs)):
            v1, v2 = old.attrs.get(name), new.attrs.get(name)
            if v1 == v2:
                continue
            if v1 is None or v2 is None:
                self.structural.append(f"attribute {name} of {selector} appeared or disappeared")
                continue
            s1 = " ".join(v1) if isinstance(v1, list) else str(v1)
            s2 = " ".join(v2) if isinstance(v2, list) else str(v2)
            if name in NEVER_LEARNED_ATTRIBUTES or (
                new.name in STRUCTURAL_TAGS and name in URL_ATTRIBUTES
            ):
                self.structural.append(f"{name} of {selector} changed (never learned)")
            elif name in URL_ATTRIBUTES:
                params = _changed_params(s1, s2)
                if params is None:
                    self.structural.append(f"{name} of {selector} points elsewhere (not learned)")
                elif params:
                    self.query[(selector, name)].update(params)
            else:
                self.attributes[selector].add(name)
        if new.name not in {"script", "style"} and _own_text(old) != _own_text(new):
            self.text.add(selector)

    def rules(self) -> NormalizeConfig:
        return NormalizeConfig(
            strip_attributes=[],
            volatile_attributes=[
                VolatileAttribute(selector=s, attributes=sorted(a))
                for s, a in sorted(self.attributes.items())
            ],
            volatile_text=sorted(self.text),
            volatile_query=[
                VolatileQuery(selector=s, attribute=attr, params=sorted(p))
                for (s, attr), p in sorted(self.query.items())
            ],
        )


# -- URLs and inline scripts -----------------------------------------------------------------------


def _urls(snapshot: Snapshot) -> set[str]:
    urls = {s.url for s in snapshot.scripts if s.url}
    return urls | {r.url for r in snapshot.requests if r.url.startswith(("http:", "https:"))}


def learn_query_params(snapshots: Sequence[Snapshot]) -> tuple[list[QueryRule], list[str]]:
    by_base: list[dict[str, set[str]]] = []
    for snap in snapshots:
        groups: dict[str, set[str]] = defaultdict(set)
        for url in _urls(snap):
            groups[_url_base(url)].add(url)
        by_base.append(groups)
    rules: dict[str, set[str]] = defaultdict(set)
    common = set.intersection(*(set(g) for g in by_base)) if by_base else set()
    for base in sorted(common):
        variants = [sorted(g[base]) for g in by_base]
        if any(len(v) != 1 for v in variants):
            continue  # several URLs share the path; too ambiguous to learn
        first = variants[0][0]
        for (other,) in variants[1:]:
            params = _changed_params(first, other)
            if params:
                rules[base].update(params)
    structural = []
    for index, groups in enumerate(by_base):
        for base in sorted(set(groups) - common):
            structural.append(f"URL {base} only seen in some captures (capture {index + 1})")
    return [QueryRule(url=u, params=sorted(p)) for u, p in sorted(rules.items())], structural


def _inline_texts(snapshot: Snapshot, store: Store) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for script in snapshot.scripts:
        if not script.inline or not script.sha256:
            continue
        try:
            text = store.get_blob(script.sha256).decode("utf-8", errors="replace")
        except (StoreError, OSError):
            continue
        out[_url_base(script.frame_url or "")].append(text)
    return out


def _template(texts: Sequence[str]) -> str | None:
    """A regex matching every text, with token holes where they differ; ``None`` if not tokens."""
    first = texts[0]
    holes: set[tuple[int, int]] = set()
    for other in texts[1:]:
        matcher = SequenceMatcher(a=first, b=other, autojunk=False)
        for op, a0, a1, b0, b1 in matcher.get_opcodes():
            if op == "equal":
                continue
            # Widen each differing span to the whole surrounding token on both sides.
            while a0 > 0 and re.fullmatch(VOLATILE_SPAN, first[a0 - 1]):
                a0 -= 1
                b0 -= 1
            while a1 < len(first) and re.fullmatch(VOLATILE_SPAN, first[a1]):
                a1 += 1
                b1 += 1
            token_a, token_b = first[a0:a1], other[b0:b1]
            if not (re.fullmatch(VOLATILE_SPAN, token_a) and re.fullmatch(VOLATILE_SPAN, token_b)):
                return None
            holes.add((a0, a1))
    if not holes:
        return None
    pattern, cursor = "", 0
    for start, end in sorted(holes):
        if start < cursor:
            return None
        pattern += re.escape(first[cursor:start]) + VOLATILE_SPAN
        cursor = end
    pattern += re.escape(first[cursor:])
    if not all(re.fullmatch(pattern, text, re.DOTALL) for text in texts):
        return None
    return pattern


def learn_inline(snapshots: Sequence[Snapshot], store: Store) -> tuple[list[InlineRule], list[str]]:
    per_capture = [_inline_texts(s, store) for s in snapshots]
    rules: list[InlineRule] = []
    structural: list[str] = []
    frames = set().union(*(set(c) for c in per_capture)) if per_capture else set()
    for frame in sorted(frames):
        lists = [c.get(frame, []) for c in per_capture]
        if len({len(lst) for lst in lists}) != 1:
            structural.append(f"inline scripts in {frame or 'the page'} differ in number")
            continue
        for position in range(len(lists[0])):
            texts = [lst[position] for lst in lists]
            if len(set(texts)) == 1:
                continue
            template = _template(texts)
            if template is None:
                structural.append(
                    f"inline script #{position + 1} in {frame or 'the page'} changed beyond "
                    "tokens (not learned)"
                )
            else:
                rules.append(InlineRule(frame=frame, template=template))
    return rules, structural


# -- visual ---------------------------------------------------------------------------------------


def learn_visual(
    snapshots: Sequence[Snapshot], store: Store, profile: str
) -> tuple[list[VisualMask], list[str]]:
    from PIL import Image

    from .analysis import analyze_pixels

    images = []
    for snap in snapshots:
        digest = snap.blobs.get("region_screenshot")
        if not digest:
            return [], []
        try:
            with Image.open(BytesIO(store.get_blob(digest))) as image:
                images.append(image.convert("RGB"))
        except (StoreError, OSError):
            return [], []
    if len({i.size for i in images}) != 1:
        return [], [f"payment region size differs between captures [{profile}] (not learned)"]
    import numpy as np

    arrays = [np.asarray(i, dtype=np.uint8).copy() for i in images]
    boxes: list[tuple[int, int, int, int]] = []
    width, height = images[0].size
    for other in arrays[1:]:
        result = analyze_pixels(arrays[0], other, threshold=15, min_region_pixels=1)
        if result.pixels.changed_percentage / 100 > MAX_MASK_SHARE:
            return [], [
                f"{result.pixels.changed_percentage:.1f}% of the payment region changed "
                f"between captures [{profile}]: too much to learn as noise"
            ]
        for region in result.regions:
            x, y, w, h = region.x, region.y, region.width, region.height
            boxes.append(
                (
                    max(0, x - MASK_PADDING),
                    max(0, y - MASK_PADDING),
                    min(width, x + w + MASK_PADDING),
                    min(height, y + h + MASK_PADDING),
                )
            )
    masks = [
        VisualMask(profile=profile, x=x0, y=y0, width=x1 - x0, height=y1 - y0)
        for x0, y0, x1, y1 in sorted(set(boxes))
    ]
    return masks, []


# -- putting it together ------------------------------------------------------------------


def learn_target(
    captures: Mapping[str, Sequence[Snapshot]], store: Store, *, now: datetime | None = None
) -> LearnedTarget:
    """Learn from ``{profile: [snapshots of the same target]}`` (each at least two)."""
    dom = _DomLearner()
    queries: list[QueryRule] = []
    inline: list[InlineRule] = []
    masks: list[VisualMask] = []
    structural: list[str] = []
    counts = set()
    for profile, snapshots in captures.items():
        counts.add(len(snapshots))
        doms = []
        for snap in snapshots:
            try:
                doms.append(store.get_blob(snap.blobs["dom"]).decode("utf-8"))
            except (KeyError, StoreError):
                continue
        for other in doms[1:]:
            dom.compare(doms[0], other)
        q, s1 = learn_query_params(snapshots)
        i, s2 = learn_inline(snapshots, store)
        m, s3 = learn_visual(snapshots, store, profile)
        queries += [r for r in q if r not in queries]
        inline += [r for r in i if r not in inline]
        masks += m
        structural += [f"[{profile}] {line}" for line in (*s1, *s2, *s3)]
    structural += sorted(set(dom.structural))
    moment = now or datetime.now(UTC)
    return LearnedTarget(
        learned_at=moment.isoformat(timespec="seconds").replace("+00:00", "Z"),
        captures=min(counts) if counts else 2,
        profiles=sorted(captures),
        normalize=dom.rules(),
        query_params=queries,
        inline_scripts=inline,
        visual_masks=masks,
        structural=list(dict.fromkeys(structural)),
    )


# -- applying learned rules ------------------------------------------------------------------


def _canonical_url(url: str, rules: Iterable[QueryRule]) -> str:
    base = _url_base(url)
    for rule in rules:
        if rule.url == base:
            return mask_query(url, rule.params)
    return url


def _blob_text(store: Store, digest: str) -> str | None:
    try:
        return store.get_blob(digest).decode("utf-8", errors="replace")
    except (StoreError, OSError):
        return None


def _sri(text: str) -> str:
    digest = hashlib.sha384(text.encode("utf-8")).digest()
    return "sha384-" + base64.b64encode(digest).decode("ascii")


def canonical_snapshot(snapshot: Snapshot, learned: LearnedTarget | None, store: Store) -> Snapshot:
    """``snapshot`` with learned volatile URL query values and inline-script tokens masked."""
    if learned is None or not (learned.query_params or learned.inline_scripts):
        return snapshot
    scripts: list[ScriptRecord] = []
    for script in snapshot.scripts:
        if script.url:
            script = replace(script, url=_canonical_url(script.url, learned.query_params))
        elif script.inline and script.sha256 and learned.inline_scripts:
            frame = _url_base(script.frame_url or "")
            rules = [r for r in learned.inline_scripts if r.frame == frame]
            text = _blob_text(store, script.sha256) if rules else None
            for rule in rules if text is not None else []:
                if re.fullmatch(rule.template, text or "", re.DOTALL):
                    # Every variant of a learned rotating script gets one stable identity.
                    script = replace(script, sha384=_sri(f"{VOLATILE}:{rule.template}"))
                    break
        scripts.append(script)
    requests: list[RequestRecord] = [
        replace(r, url=_canonical_url(r.url, learned.query_params)) for r in snapshot.requests
    ]
    return replace(snapshot, scripts=tuple(scripts), requests=tuple(requests))


def mask_images(before: Any, after: Any, masks: Iterable[VisualMask], profile: str) -> None:
    """Paint learned masks (in place) on two equally sized RGB arrays."""
    for mask in masks:
        if mask.profile != profile:
            continue
        for image in (before, after):
            image[mask.y : mask.y + mask.height, mask.x : mask.x + mask.width] = (128, 128, 128)


def describe(learned: LearnedTarget) -> list[str]:
    """Human-readable lines for the CLI and the report."""
    n = learned.normalize
    lines = [
        f"{len(n.volatile_attributes)} volatile attribute rule(s)",
        f"{len(n.volatile_text)} volatile text rule(s)",
        f"{len(n.volatile_query) + len(learned.query_params)} volatile query parameter rule(s)",
        f"{len(learned.inline_scripts)} rotating inline script(s)",
        f"{len(learned.visual_masks)} visual mask(s)",
    ]
    return lines
