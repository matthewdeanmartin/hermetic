"""Violation reporting and caller checks shared by every guard."""

from __future__ import annotations

import importlib
import importlib._bootstrap
import importlib._bootstrap_external
import threading
import zipimport
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from ..errors import PolicyViolation

_local = threading.local()

# Every active blocker contributes one list. A blocked action is appended to
# all of them, so a violation swallowed by ``except Exception`` is not lost.
_sinks: list[list[PolicyViolation]] = []

# Compared by identity, not by ``__name__``: any code can set its own
# ``__name__`` to "importlib.x", but it cannot share importlib's globals.
_IMPORT_GLOBALS = tuple(
    vars(mod)
    for mod in (
        importlib,
        importlib._bootstrap,
        importlib._bootstrap_external,
        zipimport,
    )
)


@contextmanager
def trusted() -> Iterator[None]:
    """Suspend enforcement on this thread while hermetic does its own work."""
    _local.depth = getattr(_local, "depth", 0) + 1
    try:
        yield
    finally:
        _local.depth -= 1


def is_trusted() -> bool:
    """Report whether this thread is running hermetic's own work."""
    return bool(getattr(_local, "depth", 0))


def is_import_frame(frame: Any) -> bool:
    """Report whether a frame belongs to Python's own import system."""
    return any(frame.f_globals is known for known in _IMPORT_GLOBALS)


def add_sink(sink: list[PolicyViolation]) -> None:
    """Start recording violations into ``sink``."""
    _sinks.append(sink)


def remove_sink(sink: list[PolicyViolation]) -> None:
    """Stop recording violations into ``sink`` (matched by identity)."""
    for index in range(len(_sinks) - 1, -1, -1):
        if _sinks[index] is sink:
            del _sinks[index]
            return


def violation(
    message: str, *, guard: str | None = None, target: str | None = None
) -> PolicyViolation:
    """Record a blocked action and return the exception to raise for it."""
    for sink in _sinks:
        # A separate instance: the raised one would pin frames via __traceback__.
        sink.append(PolicyViolation(message, guard=guard, target=target))
    return PolicyViolation(message, guard=guard, target=target)
