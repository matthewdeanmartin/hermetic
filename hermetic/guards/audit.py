"""Enforcement through CPython audit events, underneath the monkeypatches.

Monkeypatching replaces names, so it misses code that saved a reference before
the guard was installed and C code that never looks the name up. CPython raises
audit events at the operation itself, which covers both.

The interpreter offers no way to remove an audit hook, so one hook is added on
first use and does nothing while no guard is active. This is still not a
security boundary: code in this process can reach the hook's state.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from ._common import _local

Handler = Callable[[tuple[Any, ...]], None]


class _State:
    """Handlers per guard, and the merged table that the hook reads."""

    def __init__(self) -> None:
        """Start with no handlers."""
        self.guards: dict[str, Mapping[str, Handler]] = {}
        self.table: dict[str, Handler] = {}
        self.held = 0
        self.hooked = False


_state = _State()


def _make_hook(state: _State, local: Any) -> Callable[[str, tuple[Any, ...]], None]:
    """Build the hook on closures, which outlive module globals at shutdown."""

    def hook(event: str, args: tuple[Any, ...]) -> None:
        """Pass an event to the active guard's handler, if it has one."""
        handler = state.table.get(event)
        if handler is None or getattr(local, "depth", None):
            return
        handler(args)

    return hook


def _commit() -> None:
    """Publish the handlers in one assignment, so no thread sees half a policy."""
    if _state.held:
        return
    _state.table = {
        event: handler
        for handlers in _state.guards.values()
        for event, handler in handlers.items()
    }


@contextmanager
def transaction() -> Iterator[None]:
    """Keep enforcing the old policy until the new one is complete."""
    _state.held += 1
    try:
        yield
    finally:
        _state.held -= 1
        _commit()


def register(guard: str, handlers: Mapping[str, Handler]) -> None:
    """Activate a guard's event handlers.

    A handler runs two frames below the code that caused the event. Two guards
    must not handle the same event.
    """
    if not _state.hooked:
        sys.addaudithook(_make_hook(_state, _local))
        _state.hooked = True
    _state.guards[guard] = handlers
    _commit()


def unregister(guard: str) -> None:
    """Deactivate a guard's event handlers."""
    _state.guards.pop(guard, None)
    _commit()
