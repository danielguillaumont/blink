"""Run the collector with uvicorn, in the foreground (CLI) or a background thread (tests)."""

from __future__ import annotations

import socket
import threading
import time

import uvicorn

from ..errors import BlinkError
from ..project import Project
from ..server.security import is_loopback
from ..store import Store
from .collector import create_collector_app

DEFAULT_PORT = 8787


class CollectorServer:
    def __init__(
        self, project: Project, store: Store, *, host: str = "127.0.0.1", port: int = 0
    ) -> None:
        self.host = host
        self.loopback = is_loopback(host)
        self.app = create_collector_app(project, store)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._socket = socket.socket(family, socket.SOCK_STREAM)
        try:
            self._socket.bind((host, port))
        except OSError as exc:
            self._socket.close()
            raise BlinkError(
                f"cannot bind the collector to {host}:{port}: {exc.strerror or exc}",
                hint="use --port to pick another port",
            ) from None
        self._socket.listen(128)
        self.port = int(self._socket.getsockname()[1])
        self._server = uvicorn.Server(
            uvicorn.Config(
                self.app,
                log_level="warning",
                access_log=False,
                lifespan="off",
                server_header=False,
                # The app reads X-Forwarded-For itself, only from collect.trusted_proxies
                # (default: the loopback proxy, Caddy on the same host).
                proxy_headers=False,
            )
        )
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def endpoint(self, target: str) -> str:
        return f"{self.url}/r/{target}"

    def start(self, timeout: float = 10.0) -> CollectorServer:
        self._thread = threading.Thread(
            target=self._server.run,
            kwargs={"sockets": [self._socket]},
            daemon=True,
            name="blink-collect",
        )
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if time.monotonic() > deadline:
                self.stop()
                raise BlinkError("the collector did not start in time")
            time.sleep(0.02)
        return self

    def flush(self) -> None:
        """Write the drop counters the collector keeps in memory."""
        self.app.state.flush()

    def serve_forever(self) -> None:
        try:
            self._server.run(sockets=[self._socket])
        finally:
            self._socket.close()
            self.flush()

    def stop(self) -> None:
        self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._socket.close()
        self.flush()

    def __enter__(self) -> CollectorServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()
