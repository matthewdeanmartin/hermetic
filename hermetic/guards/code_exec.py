"""Guards that block runtime code compilation and execution helpers."""

from __future__ import annotations

import ast
import builtins
import collections
import dataclasses
import runpy
import sys
from typing import Any

from . import audit
from ._common import is_import_frame, violation

_installed = False
_originals: dict[str, Any] = {}


def _caller(depth: int = 1) -> Any:
    """Return the frame of a caller further up the stack."""
    return sys._getframe(depth + 1)  # pylint: disable=protected-access


def _is_hermetic_runner(frame: Any) -> bool:
    """Recognise hermetic's own launcher, which runs targets through runpy."""
    resolver = sys.modules.get("hermetic.resolver")
    return resolver is not None and frame.f_globals is vars(resolver)


def _is_stdlib_generator(frame: Any) -> bool:
    """Recognise `namedtuple` and `@dataclass`, which generate their methods.

    Both accept only identifiers from the caller, and blocking them would stop
    most modules from being imported at all.
    """
    return frame.f_globals is vars(collections) or frame.f_globals is vars(dataclasses)


def install(*, trace: bool = False) -> None:
    """Patch code execution entry points to raise policy violations."""
    global _installed
    if _installed:
        return
    _installed = True

    _originals["eval"] = builtins.eval
    _originals["exec"] = builtins.exec
    _originals["compile"] = builtins.compile
    _originals["runpy.run_module"] = runpy.run_module
    _originals["runpy.run_path"] = runpy.run_path

    def _trace(msg: str) -> None:
        """Emit a trace message when code execution is blocked."""
        if trace:
            print(f"[hermetic] {msg}", file=sys.stderr, flush=True)

    def _guard_eval(*a: Any, **k: Any) -> Any:
        """Reject direct calls to `eval`."""
        if _is_stdlib_generator(_caller()):
            return _originals["eval"](*a, **k)
        _trace("blocked eval")
        raise violation(
            "dynamic code execution disabled: eval", guard="code_exec", target="eval"
        )

    def _guard_exec(*a: Any, **k: Any) -> Any:
        """Allow importlib exec calls and reject other runtime exec usage."""
        frame = _caller()
        # runpy itself runs `python -m`; its public functions are guarded below.
        if (
            is_import_frame(frame)
            or _is_stdlib_generator(frame)
            or frame.f_globals is vars(runpy)
        ):
            return _originals["exec"](*a, **k)
        _trace("blocked exec")
        raise violation(
            "dynamic code execution disabled: exec", guard="code_exec", target="exec"
        )

    def _guard_compile(
        source: Any,
        filename: str,
        mode: str,
        flags: int = 0,
        dont_inherit: bool = False,
        optimize: int = -1,
        **kwargs: Any,
    ) -> Any:
        """Allow importlib compilation paths and reject other compile calls."""
        if flags & ast.PyCF_ONLY_AST or is_import_frame(_caller()):
            return _originals["compile"](
                source,
                filename,
                mode,
                flags,
                dont_inherit,
                optimize,
                **kwargs,
            )
        _trace("blocked compile")
        raise violation(
            "dynamic code execution disabled: compile",
            guard="code_exec",
            target="compile",
        )

    def _guard_run_module(*a: Any, **k: Any) -> Any:
        """Allow hermetic's own module execution helper and block others."""
        if _is_hermetic_runner(_caller()):
            return _originals["runpy.run_module"](*a, **k)
        _trace("blocked runpy.run_module")
        raise violation(
            "dynamic code execution disabled: run_module",
            guard="code_exec",
            target="run_module",
        )

    def _guard_run_path(*a: Any, **k: Any) -> Any:
        """Allow hermetic's own path execution helper and block others."""
        if _is_hermetic_runner(_caller()):
            return _originals["runpy.run_path"](*a, **k)
        _trace("blocked runpy.run_path")
        raise violation(
            "dynamic code execution disabled: run_path",
            guard="code_exec",
            target="run_path",
        )

    builtins.eval = _guard_eval
    builtins.exec = _guard_exec
    builtins.compile = _guard_compile  # type: ignore[assignment]
    runpy.run_module = _guard_run_module
    runpy.run_path = _guard_run_path

    def _on_unpickle(args: tuple[Any, ...]) -> None:
        """Reject unpickling that names a callable, whoever imported pickle."""
        name = ".".join(str(part) for part in args)
        _trace(f"blocked pickle name={name}")
        raise violation(
            f"dynamic code execution disabled: pickle({name})",
            guard="code_exec",
            target=name,
        )

    audit.register("code_exec", {"pickle.find_class": _on_unpickle})


def uninstall() -> None:
    """Restore the original code execution entry points."""
    global _installed
    if not _installed:
        return
    audit.unregister("code_exec")
    builtins.eval = _originals["eval"]
    builtins.exec = _originals["exec"]
    builtins.compile = _originals["compile"]
    runpy.run_module = _originals["runpy.run_module"]
    runpy.run_path = _originals["runpy.run_path"]
    _originals.clear()
    _installed = False
