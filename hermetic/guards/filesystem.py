# hermetic/guards/filesystem.py
"""Guards that make filesystem access readonly and optionally rooted."""

from __future__ import annotations

import builtins
import contextlib
import io
import os
import pathlib
import shutil
import sys
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qs

from . import audit
from ._common import is_import_frame, is_trusted, violation

_installed = False
_originals: list[tuple[Any, str, Any]] = []
_dont_write_bytecode = False

_PATH_WRITE_METHODS = (
    "chmod",
    "hardlink_to",
    "mkdir",
    "rename",
    "replace",
    "rmdir",
    "symlink_to",
    "touch",
    "unlink",
)

_OS_WRITE_FUNCTIONS = (
    "remove",
    "rename",
    "replace",
    "unlink",
    "rmdir",
    "mkdir",
    "makedirs",
    "chmod",
    "chown",
    "lchown",
    "link",
    "symlink",
    "truncate",
    "utime",
    "mkfifo",
    "mknod",
    "setxattr",
    "removexattr",
)

_SHUTIL_WRITE_FUNCTIONS = (
    "rmtree",
    "move",
    "copy",
    "copy2",
    "copyfile",
    "copytree",
    "chown",
    "make_archive",
    "unpack_archive",
)

# Audit events that always mean the filesystem is about to change.
_WRITE_EVENTS = (
    "os.chflags",
    "os.chmod",
    "os.chown",
    "os.link",
    "os.mkdir",
    "os.remove",
    "os.removexattr",
    "os.rename",
    "os.rmdir",
    "os.setxattr",
    "os.symlink",
    "os.truncate",
    "os.utime",
    "shutil.chown",
    "shutil.copyfile",
    "shutil.copymode",
    "shutil.copystat",
    "shutil.copytree",
    "shutil.make_archive",
    "shutil.move",
    "shutil.rmtree",
    "shutil.unpack_archive",
    "_winapi.CreateJunction",
)

_WRITE_FLAGS = (
    os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_TRUNC", 0)
)


def _norm(path: str) -> str:
    """Resolve a path to its normalized real location."""
    return os.path.normcase(os.path.realpath(path))


def _is_within(path: str, root: str) -> bool:
    """Check whether a path resolves inside the allowed root."""
    p, r = _norm(path), _norm(root)
    # A filesystem root ("/", "C:\\") already ends in a separator.
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _coerce_path(p: Any) -> str:
    """Convert a path-like input into the path the OS will use."""
    try:
        # fsdecode, not str(): str(b"/etc/passwd") is a relative path.
        return os.fsdecode(p)
    except TypeError:
        return str(p)


def install(*, fs_root: str | Iterable[str] | None = None, trace: bool = False) -> None:
    """Patch filesystem APIs to deny writes and optional out-of-root reads.

    Given several roots, a path must be inside all of them to be readable.
    """
    global _installed, _dont_write_bytecode
    if _installed:
        return
    _installed = True

    given = (fs_root,) if isinstance(fs_root, str) else tuple(fs_root or ())
    # Resolve now, so a later chdir cannot move a relative root.
    roots = tuple(os.path.realpath(root) for root in given if root)

    real_open = builtins.open
    real_os_open = os.open

    def _trace(msg: str) -> None:
        """Emit a trace message when filesystem access is blocked."""
        if trace:
            print(f"[hermetic] {msg}", file=sys.stderr, flush=True)

    def _patch(owner: Any, name: str, replacement: Any) -> None:
        """Replace an attribute and remember how to restore it."""
        if not hasattr(owner, name):
            return
        original = getattr(owner, name)
        with contextlib.suppress(AttributeError, TypeError):
            setattr(owner, name, replacement)
            _originals.append((owner, name, original))

    def _check(file: Any, writing: bool) -> None:
        """Reject writes and reads outside the root."""
        # An integer is an already-open descriptor, checked when it was opened.
        if isinstance(file, int) or is_trusted():
            return
        path = _coerce_path(file)
        if writing:
            _trace(f"blocked open write path={path}")
            raise violation(
                f"filesystem readonly: {path}", guard="filesystem", target=path
            )
        if not all(_is_within(path, root) for root in roots):
            _trace(f"blocked open read-outside-root path={path}")
            raise violation(
                f"read outside sandbox root: {path}", guard="filesystem", target=path
            )

    def open_guard(  # pylint: disable=keyword-arg-before-vararg
        file: Any, mode: str = "r", *a: Any, **k: Any
    ) -> Any:
        """Allow readonly opens and reject writes or out-of-root reads."""
        _check(file, isinstance(mode, str) and any(m in mode for m in "wax+"))
        return real_open(file, mode, *a, **k)

    def os_open_guard(
        path: Any, flags: int, mode: int = 0o777, *, dir_fd: Any = None
    ) -> int:
        """Apply the open policy to `os.open`, which returns a descriptor."""
        name = _coerce_path(path)
        if roots and dir_fd is not None and not os.path.isabs(name):
            # Relative to an arbitrary directory: cannot be shown to be inside.
            _trace(f"blocked open read-outside-root path={name}")
            raise violation(
                f"read outside sandbox root: {name}", guard="filesystem", target=name
            )
        _check(path, bool(flags & _WRITE_FLAGS))
        return real_os_open(path, flags, mode, dir_fd=dir_fd)

    def path_open_guard(self: Any, *a: Any, **k: Any) -> Any:
        """Apply the open policy to `Path.open`."""
        return open_guard(str(self), *a, **k)

    def _deny(*a: Any, **k: Any) -> None:  # pylint: disable=unused-argument
        """Reject filesystem mutation helpers."""
        _trace("blocked fs mutation")
        raise violation("filesystem mutation disabled", guard="filesystem")

    _patch(builtins, "open", open_guard)
    # io.open is documented as identical to builtins.open. Patch it too so
    # libraries that did `from io import open` get our guarded version.
    _patch(io, "open", open_guard)
    _patch(pathlib.Path, "open", path_open_guard)
    _patch(os, "open", os_open_guard)
    for name in _OS_WRITE_FUNCTIONS:
        _patch(os, name, _deny)
    for name in _PATH_WRITE_METHODS:
        _patch(pathlib.Path, name, _deny)
    # shutil mutators look os.* up at call time in CPython, so patching os is
    # usually enough, but patch the documented entry points directly as well.
    for name in _SHUTIL_WRITE_FUNCTIONS:
        _patch(shutil, name, _deny)
    # posix.open is the C-level alias on POSIX; on Windows there's nt.open.
    for native_name in ("posix", "nt"):
        native = sys.modules.get(native_name)
        if native is not None:
            _patch(native, "open", os_open_guard)

    # Importing an uncached module would otherwise try to write its .pyc.
    _dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True

    def _on_open(args: tuple[Any, ...]) -> None:
        """Check every open, whichever API reached it."""
        path, mode, flags = args[0], args[1], args[2] or 0
        writing = bool(flags & _WRITE_FLAGS) or (
            isinstance(mode, str) and any(m in mode for m in "wax+")
        )
        if not writing and roots:
            try:
                caller = sys._getframe(2)  # pylint: disable=protected-access
            except ValueError:
                return  # the interpreter itself, opening the script it was given
            if is_import_frame(caller):
                return  # imports are not confined to the root
        _check(path, writing)

    def _on_sqlite(args: tuple[Any, ...]) -> None:
        """SQLite opens files itself; allow only memory and read-only URIs."""
        name = _coerce_path(args[0])
        if name in ("", ":memory:"):
            return
        if name.startswith("file:"):
            path, _, query = name[len("file:") :].partition("?")
            options = parse_qs(query)
            if options.get("mode") == ["memory"] or path == ":memory:":
                return
            if options.get("mode") == ["ro"] or options.get("immutable") == ["1"]:
                _check(path, False)
                return
            name = path
        _check(name, True)

    audit.register(
        "filesystem",
        {
            **dict.fromkeys(_WRITE_EVENTS, lambda args: _deny()),
            "open": _on_open,
            "sqlite3.connect": _on_sqlite,
        },
    )


def uninstall() -> None:
    """Restore the original filesystem APIs."""
    global _installed
    if not _installed:
        return
    audit.unregister("filesystem")
    for owner, name, original in reversed(_originals):
        setattr(owner, name, original)
    _originals.clear()
    sys.dont_write_bytecode = _dont_write_bytecode
    _installed = False
