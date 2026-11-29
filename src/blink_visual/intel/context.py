"""The intel view detectors use: the cache plus the settings needed to read it."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from ..config import IntelConfig
from .db import IntelDB, open_intel

if TYPE_CHECKING:
    from ..project import Project


@dataclass
class IntelContext:
    db: IntelDB
    config: IntelConfig

    @cached_property
    def libraries(self) -> frozenset[str]:
        """Libraries with fingerprints in the cache (only these can be judged)."""
        return frozenset(self.db.libraries())


@contextmanager
def intel_context(project: Project, *, create: bool = False) -> Iterator[IntelContext | None]:
    """The project's intel cache, or ``None`` when disabled or never updated."""
    config = project.config.intel
    if not config.enabled and not create:
        yield None
        return
    with open_intel(project.store_dir / config.db, create=create) as db:
        yield None if db is None else IntelContext(db, config)
