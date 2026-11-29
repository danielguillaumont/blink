"""HTTP for ``blink intel update``: HTTPS only (plain HTTP to loopback for the lab), bounded."""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from typing import Any, Protocol
from urllib.parse import urlsplit

from .._meta import dist_version
from ..errors import BlinkError

MAX_RESPONSE_BYTES = 20 * 1024 * 1024


class IntelFetchError(BlinkError):
    """A source could not be reached or returned something unusable."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class Fetcher(Protocol):
    def get_json(self, url: str) -> Any: ...

    def post_json(self, url: str, payload: Any) -> Any: ...


def _allowed(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname:
        host = parts.hostname
        try:
            if host == "localhost" or ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
    raise IntelFetchError(f"refusing to fetch {url}: intel sources must use https://")


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    """Redirects must meet the same rule as the first URL (no downgrade to plain HTTP)."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        _allowed(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_CheckedRedirects)


class HttpFetcher:
    """urllib with a timeout, a size cap and a generic User-Agent (no project details)."""

    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout
        self.requests = 0

    def _send(self, request: urllib.request.Request) -> Any:
        _allowed(request.full_url)
        request.add_header("User-Agent", f"blink-intel/{dist_version()}")
        request.add_header("Accept", "application/json, application/rdap+json")
        self.requests += 1
        try:
            # _allowed() checked the scheme: https, or http to loopback only.
            with _OPENER.open(request, timeout=self.timeout) as response:  # nosec B310
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise IntelFetchError(f"{request.full_url}: HTTP {exc.code}", status=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise IntelFetchError(f"{request.full_url}: {reason}") from None
        if len(body) > MAX_RESPONSE_BYTES:
            raise IntelFetchError(f"{request.full_url}: response larger than 20 MB")
        try:
            return json.loads(body)
        except ValueError:
            raise IntelFetchError(f"{request.full_url}: not JSON") from None

    def get_json(self, url: str) -> Any:
        return self._send(urllib.request.Request(url, method="GET"))  # noqa: S310

    def post_json(self, url: str, payload: Any) -> Any:
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=data, method="POST")  # noqa: S310
        request.add_header("Content-Type", "application/json")
        return self._send(request)


class OfflineFetcher:
    """``--offline``: any network access is an error, so only the cache is used."""

    requests = 0

    def get_json(self, url: str) -> Any:
        raise IntelFetchError(f"offline: not fetching {url}")

    def post_json(self, url: str, payload: Any) -> Any:
        raise IntelFetchError(f"offline: not fetching {url}")
