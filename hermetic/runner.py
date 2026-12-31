"""Target execution helpers for in-process and bootstrap modes."""

from __future__ import annotations

import os
import shutil
import sys
import traceback
from dataclasses import asdict
from typing import Any

from hermetic.blocker import BlockConfig, hermetic_blocker, swallowed
from hermetic.bootstrap import guards_loaded, write_sitecustomize
from hermetic.errors import BootstrapError, PolicyViolation
from hermetic.profiles import GuardConfig
from hermetic.resolver import (
    TargetSpec,
    invoke_inprocess,
    is_python,
    resolve,
    shebang_args,
)


def config_to_flags(cfg: GuardConfig) -> dict[str, Any]:
    """Convert a guard config into bootstrap-compatible flag data."""
    return asdict(cfg)


def _interpreter_options(args: list[str]) -> tuple[str, bool]:
    """Scan Python's own options, stopping where the program begins.

    Returns the options that stop sitecustomize from loading, and whether
    Python will only print information instead of running a program.
    """
    unsafe = ""
    rest = iter(args)
    for arg in rest:
        if arg in (
            "--version",
            "--help",
            "--help-env",
            "--help-xoptions",
            "--help-all",
        ):
            return unsafe, True
        if arg == "--check-hash-based-pycs":
            next(rest, None)
            continue
        if arg.startswith("-V:"):  # the Windows launcher selecting a version
            continue
        if not arg.startswith("-") or arg in ("-", "--"):
            break
        # Short options can be combined, and may take a value: -Bc CODE, -Wd.
        for index, letter in enumerate(arg[1:], start=1):
            if letter in "cm":
                return unsafe, False
            if letter in "hV?":
                return unsafe, True
            if letter in "IES":
                unsafe += letter
            if letter in "WX":
                if index == len(arg) - 1:
                    next(rest, None)
                break
    return unsafe, False


def _run_bootstrapped(
    exe_path: str, args: list[str], cfg: GuardConfig
) -> int:  # pragma: no cover - exercised in subprocesses
    """Run a target in its own interpreter, with guards loaded at startup."""
    options = args if is_python(exe_path) else shebang_args(exe_path)
    unsafe, info_only = _interpreter_options(options)
    if unsafe and not info_only:
        flags = " ".join(f"-{letter}" for letter in dict.fromkeys(unsafe))
        raise BootstrapError(
            f"refusing to run {exe_path}: Python's {flags} would skip the guards"
        )

    env = os.environ.copy()
    site_dir = None
    if not info_only:  # `python --version` runs no code, and so would not clean up
        site_dir = write_sitecustomize(config_to_flags(cfg))
        # An empty entry in PYTHONPATH means the current directory; do not add one.
        inherited = env.get("PYTHONPATH")
        env["PYTHONPATH"] = os.pathsep.join(filter(None, (site_dir, inherited)))

    if sys.platform == "win32":
        # On Windows, os.execve is not a true process replacement.
        # Use subprocess.run to spawn the child, wait for it, and exit
        # with its return code. This is more idiomatic for Windows.
        import subprocess  # nosec

        try:
            completed = subprocess.run([exe_path, *args], env=env, check=False)  # nosec
            if site_dir and not guards_loaded(site_dir):
                raise BootstrapError(
                    f"{exe_path} ran WITHOUT guards: it never loaded sitecustomize"
                )
            sys.exit(completed.returncode)
        except FileNotFoundError:
            print(f"hermetic: command not found: {exe_path}", file=sys.stderr)
            return 127  # Standard exit code for "command not found"
        finally:
            if site_dir:
                shutil.rmtree(site_dir, ignore_errors=True)

    # On Unix-like systems, replace the current process for a seamless handoff.
    try:
        os.execve(exe_path, [exe_path, *args], env)  # nosec
    except OSError as e:
        if site_dir:
            shutil.rmtree(site_dir, ignore_errors=True)
        raise BootstrapError(f"cannot run {exe_path}: {e}") from e
    return 0  # only reached when execve is mocked


def _exit_status(value: Any) -> int:
    """Convert a console script's return value the way `sys.exit` does."""
    if value is None or isinstance(value, dict):  # runpy returns module globals
        return 0
    if isinstance(value, int):
        return value
    print(value, file=sys.stderr)
    return 1


def run(target: str, target_argv: list[str], cfg: GuardConfig) -> int:
    """Run a target under the requested guard configuration."""
    spec: TargetSpec = resolve(target)

    if spec.mode == "bootstrap" and spec.exe_path and spec.interp_path:
        return _run_bootstrapped(spec.exe_path, target_argv[1:], cfg)

    # in-process: install guards then import/invoke
    # set argv for target exactly as provided after `--`
    sys.argv = target_argv
    blocker = hermetic_blocker(BlockConfig.from_guard_config(cfg))
    try:
        with blocker:
            status = _exit_status(invoke_inprocess(spec))
    except PolicyViolation as e:
        print(f"hermetic: blocked action: {e}", file=sys.stderr)
        return 2
    except SystemExit as e:
        status = _exit_status(e.code)
    except Exception:
        # The target may have wrapped a violation in an exception of its own.
        if cfg.lenient or not blocker.violations:
            raise
        traceback.print_exc()
        status = 1
    if blocker.violations and not cfg.lenient:
        print(
            f"hermetic: blocked action: {swallowed(blocker.violations)}",
            file=sys.stderr,
        )
        return 2
    return status
