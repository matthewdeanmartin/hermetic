"""Guards that deny environment reads and mutations."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator, MutableMapping
from typing import Any, NoReturn, TypeVar, cast

from . import audit
from ._common import violation

_installed = False
_originals: dict[str, Any] = {}


_KT = TypeVar("_KT")
_VT = TypeVar("_VT")


class _GuardedEnviron(MutableMapping[_KT, _VT]):
    """Mapping wrapper that rejects all environment access."""

    def __init__(self, backing: MutableMapping[_KT, _VT], trace: bool = False) -> None:
        """Wrap an existing environment mapping with denial behavior."""
        self._backing = backing
        self._trace_enabled = trace

    def _trace(self, msg: str) -> None:
        """Emit a trace message when environment access is blocked."""
        if self._trace_enabled:
            print(f"[hermetic] {msg}", file=sys.stderr, flush=True)

    def _deny_read(self) -> NoReturn:
        """Reject any attempt to inspect environment state."""
        self._trace("blocked environment read")
        raise violation("environment disabled", guard="environment")

    def _deny_write(self) -> NoReturn:
        """Reject any attempt to mutate environment state."""
        self._trace("blocked environment mutation")
        raise violation("environment mutation disabled", guard="environment")

    def __getitem__(self, key: _KT) -> _VT:
        """Block environment key lookups."""
        return self._deny_read()

    def __setitem__(self, key: _KT, value: _VT) -> None:
        """Block environment assignments."""
        self._deny_write()

    def __delitem__(self, key: _KT) -> None:
        """Block environment deletions."""
        self._deny_write()

    def __iter__(self) -> Iterator[_KT]:  # pylint: disable=non-iterator-returned
        """Block iteration over environment keys."""
        return self._deny_read()

    def __len__(self) -> int:  # pylint: disable=invalid-length-returned
        """Block size checks against the environment."""
        return self._deny_read()

    def get(self, key: _KT, default: Any = None) -> Any:
        """Block dictionary-style environment reads."""
        return self._deny_read()

    def copy(self) -> dict[_KT, _VT]:
        """Block copying the environment mapping."""
        return self._deny_read()

    def items(self) -> Any:
        """Block iteration over environment items."""
        return self._deny_read()

    def keys(self) -> Any:
        """Block iteration over environment keys."""
        return self._deny_read()

    def values(self) -> Any:
        """Block iteration over environment values."""
        return self._deny_read()

    def __contains__(self, key: object) -> bool:
        """Block membership checks against environment keys."""
        return self._deny_read()

    def pop(self, key: _KT, default: Any = None) -> Any:
        """Block removal of individual environment keys."""
        return self._deny_write()

    def popitem(self) -> tuple[_KT, _VT]:
        """Block removal of arbitrary environment pairs."""
        return self._deny_write()

    def clear(self) -> None:
        """Block clearing the environment mapping."""
        self._deny_write()

    def setdefault(self, key: _KT, default: Any = None) -> Any:
        """Block setdefault calls on the environment mapping."""
        return self._deny_write()

    def update(  # pylint: disable=arguments-differ,unused-argument
        self,  # pylint: disable=arguments-differ,unused-argument
        *args: Any,  # pylint: disable=arguments-differ,unused-argument
        **kwargs: Any,  # pylint: disable=arguments-differ,unused-argument
    ) -> None:
        """Block bulk environment updates."""
        self._deny_write()

    def __repr__(self) -> str:  # pylint: disable=invalid-repr-returned
        """Block stringifying the environment mapping."""
        return self._deny_read()


def install(*, trace: bool = False) -> None:
    """Patch environment APIs so reads and writes are denied."""
    global _installed
    if _installed:
        return
    _installed = True

    _originals["os.environ"] = os.environ
    _originals["os.getenv"] = os.getenv
    _originals["os.putenv"] = os.putenv
    _originals["os.unsetenv"] = os.unsetenv

    def _trace(msg: str) -> None:
        """Emit a trace message when environment access is blocked."""
        if trace:
            print(f"[hermetic] {msg}", file=sys.stderr, flush=True)

    def _deny_read(*a: Any, **k: Any) -> None:  # pylint: disable=unused-argument
        """Reject helper-based environment reads."""
        _trace("blocked environment read")
        raise violation("environment disabled", guard="environment")

    def _deny_write(*a: Any, **k: Any) -> None:  # pylint: disable=unused-argument
        """Reject helper-based environment mutations."""
        _trace("blocked environment mutation")
        raise violation("environment mutation disabled", guard="environment")

    os.environ = cast(Any, _GuardedEnviron(os.environ, trace=trace))
    if hasattr(os, "environb"):
        _originals["os.environb"] = os.environb
        os.environb = cast(Any, _GuardedEnviron(os.environb, trace=trace))
    os.getenv = cast(Any, _deny_read)
    os.putenv = _deny_write
    os.unsetenv = _deny_write

    audit.register(
        "environment",
        {
            "os.putenv": lambda args: _deny_write(),
            "os.unsetenv": lambda args: _deny_write(),
        },
    )


def uninstall() -> None:
    """Restore the original environment APIs."""
    global _installed
    if not _installed:
        return
    audit.unregister("environment")
    os.environ = _originals["os.environ"]
    os.getenv = _originals["os.getenv"]
    os.putenv = _originals["os.putenv"]
    os.unsetenv = _originals["os.unsetenv"]
    if "os.environb" in _originals and hasattr(os, "environb"):
        os.environb = _originals["os.environb"]
    _originals.clear()
    _installed = False
