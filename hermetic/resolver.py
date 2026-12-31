"""Resolve targets into importable or bootstrapable execution specs."""

from __future__ import annotations

import importlib
import importlib.metadata
import os
import re
import runpy
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from hermetic.util import which

SHEBANG_RE = re.compile(r"^#!\s*(\S+)\s*(.*?)\s*$")
PYTHON_RE = re.compile(r"^(python[\d.]*t?|pythonw|py)(\.exe)?$", re.IGNORECASE)


@dataclass
class TargetSpec:
    """Describe how hermetic should launch a requested target."""

    module: str
    attr: str  # "__main__" to run as script
    mode: str  # "inprocess" or "bootstrap"
    exe_path: str | None = None
    interp_path: str | None = None


def _console_entry(name: str) -> tuple[str, str] | None:
    """Resolve a console script name to its module and attribute."""
    eps = importlib.metadata.entry_points()
    group: Iterable[importlib.metadata.EntryPoint]
    try:
        group = eps.select(group="console_scripts")
    except Exception:
        group = [e for e in eps if getattr(e, "group", None) == "console_scripts"]
    for ep in group:
        if ep.name == name:
            if ":" in ep.value:
                m, a = ep.value.split(":", 1)
            else:
                m, a = ep.value, "__main__"
            return m, a
    return None


def _parse_shebang(exe: str) -> tuple[str, list[str]] | None:
    """Read the interpreter and its arguments from a script's shebang."""
    try:
        with open(exe, "rb") as f:
            first = f.readline().decode(errors="ignore")
    except OSError:
        return None
    m = SHEBANG_RE.match(first)
    if not m:
        return None
    interpreter, args = m.group(1), m.group(2).split()
    if os.path.basename(interpreter) == "env":
        # `#!/usr/bin/env [-S] [NAME=value] python3 [args]`
        while args and (args[0].startswith("-") or "=" in args[0]):
            args.pop(0)
        if args:
            name = args.pop(0)
            interpreter = which(name) or name
    return interpreter, args


def _script_shebang(exe: str) -> str | None:
    """Return the interpreter that a script's shebang selects."""
    parsed = _parse_shebang(exe)
    return parsed[0] if parsed else None


def shebang_args(exe: str) -> list[str]:
    """Return the interpreter arguments in a script's shebang."""
    parsed = _parse_shebang(exe)
    return parsed[1] if parsed else []


def is_python(path: str) -> bool:
    """Check whether an executable is a Python interpreter or launcher."""
    return bool(PYTHON_RE.match(os.path.basename(path)))


def resolve(target: str) -> TargetSpec:
    """Choose the execution strategy for a target string."""
    # module:attr shortcut, but not a Windows path such as C:\\Python\\python.exe
    if ":" in target and not re.search(r"[\\/]", target):
        m, a = target.split(":", 1)
        return TargetSpec(module=m, attr=a, mode="inprocess")

    # console script
    ep = _console_entry(target)
    if ep:
        exe = which(target)
        if exe:
            sheb = _script_shebang(exe)
            same = os.path.realpath(sys.executable) == os.path.realpath(
                sheb or sys.executable
            )
            return TargetSpec(
                module=ep[0],
                attr=ep[1],
                mode=("inprocess" if same else "bootstrap"),
                exe_path=exe,
                interp_path=sheb or sys.executable,
            )
        return TargetSpec(module=ep[0], attr=ep[1], mode="inprocess")

    # NEW: arbitrary PATH executable handling (python, py.exe, or any python-shebang script)
    exe = which(target)
    if exe:
        sheb = _script_shebang(exe)
        if is_python(exe) or (sheb and "python" in os.path.basename(sheb).lower()):
            # We can bootstrap by injecting sitecustomize.
            return TargetSpec(
                module="",
                attr="__main__",
                mode="bootstrap",
                exe_path=exe,
                interp_path=sheb or exe,
            )

    # module as script (fallback)
    return TargetSpec(module=target, attr="__main__", mode="inprocess")


def invoke_inprocess(spec: TargetSpec) -> Any:
    """Import or run a target directly inside the current interpreter."""
    sys.modules.pop(spec.module, None)  # ensure fresh import after guards
    if spec.attr == "__main__":
        return runpy.run_module(spec.module, run_name="__main__")
    mod = importlib.import_module(spec.module)
    func = getattr(mod, spec.attr)
    if callable(func):
        return func()
    # Fallback: execute module as script
    return runpy.run_module(spec.module, run_name="__main__")
