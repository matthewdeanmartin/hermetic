"""Guards that block sys.path, cwd, and site mutation hooks."""

from __future__ import annotations

import os
import pkgutil
import site
import sys
from typing import Any, NoReturn, SupportsIndex

from . import audit
from ._common import is_import_frame, violation

_installed = False
_originals: dict[str, Any] = {}


class _GuardedList(list[Any]):
    """List variant that rejects mutation attempts."""

    def __init__(self, values: list[Any], label: str, trace: bool = False) -> None:
        """Wrap a list-like interpreter surface with mutation denial."""
        super().__init__(values)
        self._label = label
        self._trace_enabled = trace

    def _deny(self) -> NoReturn:
        """Raise a policy violation for list mutation."""
        if self._trace_enabled:
            print(
                f"[hermetic] blocked {self._label} mutation",
                file=sys.stderr,
                flush=True,
            )
        raise violation(
            f"interpreter mutation disabled: {self._label}",
            guard="interpreter",
            target=self._label,
        )

    def append(self, item: Any) -> None:  # pylint: disable=unused-argument
        """Block appending to the guarded list."""
        self._deny()

    def extend(self, values: Any) -> None:  # pylint: disable=unused-argument
        """Block extending the guarded list."""
        self._deny()

    def insert(
        self,
        index: SupportsIndex,
        item: Any,  # pylint: disable=unused-argument
    ) -> None:
        """Block insertion into the guarded list."""
        self._deny()

    def pop(self, index: SupportsIndex = -1) -> Any:  # pylint: disable=unused-argument
        """Block popping from the guarded list."""
        return self._deny()

    def remove(self, item: Any) -> None:  # pylint: disable=unused-argument
        """Block removal from the guarded list."""
        self._deny()

    def clear(self) -> None:
        """Block clearing the guarded list."""
        self._deny()

    def sort(
        self,
        *args: Any,
        **kwargs: Any,  # pylint: disable=unused-argument
    ) -> None:
        """Block sorting the guarded list."""
        self._deny()

    def reverse(self) -> None:
        """Block reversing the guarded list."""
        self._deny()

    def __setitem__(self, key: Any, value: Any) -> None:
        """Block item assignment on the guarded list."""
        self._deny()

    def __delitem__(self, key: Any) -> None:
        """Block item deletion on the guarded list."""
        self._deny()

    def __iadd__(self, other: Any) -> _GuardedList:  # type: ignore[misc]
        """Block in-place concatenation on the guarded list."""
        return self._deny()

    def __imul__(self, other: Any) -> _GuardedList:  # type: ignore[misc]
        """Block in-place repetition on the guarded list."""
        return self._deny()


class _GuardedDict(dict[Any, Any]):
    """Dict variant that rejects mutation, except by the import system.

    Python itself stores a finder here for each directory it imports from, so
    blocking every write would block ordinary imports.
    """

    def __init__(self, values: dict[Any, Any], label: str, trace: bool = False) -> None:
        """Wrap a dict-like interpreter surface with mutation denial."""
        super().__init__(values)
        self._label = label
        self._trace_enabled = trace

    @staticmethod
    def _by_import_system() -> bool:
        """Report whether the import system is calling the method above."""
        frame = sys._getframe(2)  # pylint: disable=protected-access
        return is_import_frame(frame) or frame.f_globals is vars(pkgutil)

    def _deny(self) -> NoReturn:
        """Raise a policy violation for dict mutation."""
        if self._trace_enabled:
            print(
                f"[hermetic] blocked {self._label} mutation",
                file=sys.stderr,
                flush=True,
            )
        raise violation(
            f"interpreter mutation disabled: {self._label}",
            guard="interpreter",
            target=self._label,
        )

    def __setitem__(self, key: Any, value: Any) -> None:
        """Block item assignment on the guarded mapping."""
        if self._by_import_system():
            super().__setitem__(key, value)
            return
        self._deny()

    def __delitem__(self, key: Any) -> None:
        """Block item deletion on the guarded mapping."""
        if self._by_import_system():
            super().__delitem__(key)
            return
        self._deny()

    def clear(self) -> None:
        """Block clearing the guarded mapping."""
        self._deny()

    def pop(
        self,
        key: Any,
        default: Any = None,  # pylint: disable=unused-argument
    ) -> Any:
        """Block popping a key from the guarded mapping."""
        return self._deny()

    def popitem(self) -> tuple[Any, Any]:
        """Block popping an arbitrary item from the guarded mapping."""
        return self._deny()

    def setdefault(
        self,
        key: Any,
        default: Any = None,
    ) -> Any:
        """Block setdefault on the guarded mapping."""
        if self._by_import_system():
            return super().setdefault(key, default)
        self._deny()

    def update(
        self,
        *args: Any,
        **kwargs: Any,  # pylint: disable=unused-argument
    ) -> None:
        """Block bulk updates on the guarded mapping."""
        self._deny()


def install(*, trace: bool = False) -> None:
    """Patch interpreter mutation surfaces to raise policy violations."""
    global _installed
    if _installed:
        return
    _installed = True

    _originals["sys.path"] = sys.path
    _originals["sys.meta_path"] = sys.meta_path
    _originals["sys.path_hooks"] = sys.path_hooks
    _originals["sys.path_importer_cache"] = sys.path_importer_cache
    _originals["os.chdir"] = os.chdir
    if hasattr(os, "fchdir"):
        _originals["os.fchdir"] = os.fchdir
    _originals["site.addsitedir"] = site.addsitedir

    def _trace(msg: str) -> None:
        """Emit a trace message when interpreter mutation is blocked."""
        if trace:
            print(f"[hermetic] {msg}", file=sys.stderr, flush=True)

    def _deny_chdir(*a: Any, **k: Any) -> None:  # pylint: disable=unused-argument
        """Reject attempts to change the current working directory."""
        _trace("blocked os.chdir")
        raise violation(
            "interpreter mutation disabled: chdir", guard="interpreter", target="chdir"
        )

    def _deny_fchdir(*a: Any, **k: Any) -> None:  # pylint: disable=unused-argument
        """Reject attempts to change directories by file descriptor."""
        _trace("blocked os.fchdir")
        raise violation(
            "interpreter mutation disabled: fchdir",
            guard="interpreter",
            target="fchdir",
        )

    def _deny_addsitedir(*a: Any, **k: Any) -> None:  # pylint: disable=unused-argument
        """Reject attempts to extend site-package search paths."""
        _trace("blocked site.addsitedir")
        raise violation(
            "interpreter mutation disabled: addsitedir",
            guard="interpreter",
            target="addsitedir",
        )

    sys.path = _GuardedList(list(sys.path), "sys.path", trace=trace)
    sys.meta_path = _GuardedList(list(sys.meta_path), "sys.meta_path", trace=trace)
    sys.path_hooks = _GuardedList(list(sys.path_hooks), "sys.path_hooks", trace=trace)
    sys.path_importer_cache = _GuardedDict(
        dict(sys.path_importer_cache), "sys.path_importer_cache", trace=trace
    )
    os.chdir = _deny_chdir
    if hasattr(os, "fchdir"):
        os.fchdir = _deny_fchdir
    site.addsitedir = _deny_addsitedir

    audit.register("interpreter", {"os.chdir": lambda args: _deny_chdir()})


def uninstall() -> None:
    """Restore the original interpreter mutation surfaces."""
    global _installed
    if not _installed:
        return
    audit.unregister("interpreter")
    sys.path = _originals["sys.path"]
    sys.meta_path = _originals["sys.meta_path"]
    sys.path_hooks = _originals["sys.path_hooks"]
    sys.path_importer_cache = _originals["sys.path_importer_cache"]
    os.chdir = _originals["os.chdir"]
    if "os.fchdir" in _originals and hasattr(os, "fchdir"):
        os.fchdir = _originals["os.fchdir"]
    site.addsitedir = _originals["site.addsitedir"]
    _originals.clear()
    _installed = False
