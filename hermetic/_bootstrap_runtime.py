"""Activates guards inside a target interpreter. See ``bootstrap.py``."""

from __future__ import annotations

import atexit
import contextlib
import gc
import io
import os
import sys
from typing import Any

from .blocker import BlockConfig, hermetic_blocker, swallowed


def _exit(message: object) -> None:
    """End the process with status 2 from a place that cannot set a status."""
    print(f"hermetic: blocked action: {message}", file=sys.stderr)
    # os._exit skips the flush that normal interpreter shutdown would do.
    for obj in gc.get_objects():
        if issubclass(type(obj), io.IOBase):
            with contextlib.suppress(Exception):
                obj.flush()
    os._exit(2)


def activate(flags: dict[str, Any]) -> None:
    """Install the guards that ``flags`` describe for the rest of the process."""
    lenient = flags.pop("lenient", False)
    blocker = hermetic_blocker(BlockConfig.from_kwargs(**flags))

    original_excepthook = sys.excepthook

    def excepthook(exctype: Any, value: Any, tb: Any) -> None:
        """Turn an uncaught violation into one line and exit status 2."""
        # By name, because a target that uses hermetic has its own class.
        if exctype.__name__ == "PolicyViolation":
            _exit(value)
        original_excepthook(exctype, value, tb)

    def report_swallowed() -> None:
        """Fail the run if the target caught a violation and carried on."""
        if blocker.violations:
            _exit(swallowed(blocker.violations))

    sys.excepthook = excepthook
    if not lenient:
        # Registered before the target's own handlers, so it runs after them.
        atexit.register(report_swallowed)
    blocker.__enter__()  # pylint: disable=unnecessary-dunder-call
