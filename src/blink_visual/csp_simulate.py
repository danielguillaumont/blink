"""``blink csp simulate``: what a candidate CSP would block, before deploying it.

The target is captured as usual (journey included) with the candidate policy added to every
document response as ``Content-Security-Policy-Report-Only`` (request interception). The page
keeps working, and every ``securitypolicyviolation`` event is recorded: directive, blocked URL
(no query string), the script that caused it and the line. Nothing is sent anywhere.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .capture.browser import Capturer
from .config import ProfileConfig, TargetConfig
from .rum import clean_url
from .store import Store

if TYPE_CHECKING:
    from playwright.sync_api import BrowserContext, Route

    from .capture.models import Snapshot

BINDING = "__blinkCspViolation"
LISTENER_JS = """(() => {
  const report = window[BINDING];
  if (typeof report !== 'function') return;
  document.addEventListener('securitypolicyviolation', (e) => {
    if (e.disposition !== 'report') return;
    report({directive: e.effectiveDirective, blocked: e.blockedURI, source: e.sourceFile,
            line: e.lineNumber, column: e.columnNumber, document: e.documentURI});
  }, true);
})();
""".replace("BINDING", json.dumps(BINDING))
MAX_VIOLATIONS = 500


@dataclass(frozen=True)
class Violation:
    directive: str
    blocked: str
    """A URL without query, or a keyword: ``inline``, ``eval``…"""
    source: str = ""
    line: int = 0
    document: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive": self.directive,
            "blocked": self.blocked,
            "source": self.source,
            "line": self.line,
            "document": self.document,
        }


@dataclass
class Simulation:
    policy: str
    target: str
    profile: str
    violations: list[Violation] = field(default_factory=list)
    snapshot_id: str | None = None

    @property
    def would_block(self) -> list[Violation]:
        """Unique violations, in first-seen order."""
        seen: dict[tuple[str, str, str, int], Violation] = {}
        for v in self.violations:
            seen.setdefault((v.directive, v.blocked, v.source, v.line), v)
        return list(seen.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "profile": self.profile,
            "policy": self.policy,
            "snapshot": self.snapshot_id,
            "would_block": [v.to_dict() for v in self.would_block],
        }


def validate_policy(policy: str) -> str:
    text = " ".join(policy.split())
    if not text or len(text) > 8192:
        raise ValueError("the policy must be between 1 and 8192 characters")
    if any(ch in text for ch in "\r\n\x00"):
        raise ValueError("the policy must be a single header value")
    return text.rstrip(";")


def policy_hook(policy: str, sink: list[Violation]) -> Callable[[BrowserContext], None]:
    """A Capturer context hook that injects ``policy`` as report-only and records violations."""

    def on_violation(_source: Any, data: Any) -> None:
        if not isinstance(data, dict) or len(sink) >= MAX_VIOLATIONS:
            return
        blocked = str(data.get("blocked") or "")
        sink.append(
            Violation(
                directive=str(data.get("directive") or "")[:60],
                blocked=clean_url(blocked) or blocked[:40],
                source=clean_url(data.get("source")),
                line=int(data.get("line") or 0),
                document=clean_url(data.get("document")),
            )
        )

    def handle(route: Route) -> None:
        if route.request.resource_type != "document":
            route.fallback()
            return
        response = route.fetch()
        headers = {
            k: v
            for k, v in response.headers.items()
            if k.lower() != "content-security-policy-report-only"
        }
        headers["Content-Security-Policy-Report-Only"] = policy
        route.fulfill(response=response, headers=headers)

    def hook(context: BrowserContext) -> None:
        context.expose_binding(BINDING, on_violation)
        context.add_init_script(LISTENER_JS)
        context.route("**/*", handle)

    return hook


def simulate(
    target: TargetConfig,
    profile_name: str,
    profile: ProfileConfig,
    capturer: Capturer,
    store: Store,
    policy: str,
) -> tuple[Simulation, Snapshot]:
    policy = validate_policy(policy)
    violations: list[Violation] = []
    hook = policy_hook(policy, violations)
    capturer.context_hooks.append(hook)
    try:
        snapshot = capturer.capture(target, profile_name, profile, store)
    finally:
        capturer.context_hooks.remove(hook)
    result = Simulation(policy, target.name, profile_name, violations, snapshot.id)
    return result, snapshot


def report_only_header(policy: str, endpoint: str | None) -> str:
    """The header to deploy for a trial period, optionally reporting to ``blink collect``."""
    value = validate_policy(policy)
    if endpoint:
        value += f"; report-uri {endpoint}; report-to blink"
        return (
            f'Reporting-Endpoints: blink="{endpoint}"\nContent-Security-Policy-Report-Only: {value}'
        )
    return f"Content-Security-Policy-Report-Only: {value}"
