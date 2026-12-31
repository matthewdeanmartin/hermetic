# hermetic/bootstrap.py
"""Carry hermetic's guards into another Python interpreter.

The target interpreter may not have hermetic installed, so the guard modules
themselves are copied to a temporary directory next to a ``sitecustomize``
that Python imports at startup. They are the same files that guard in-process
runs; there is no second implementation.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from importlib.resources import files
from typing import Any

from .errors import BootstrapError

# A private name, so that a target which uses hermetic itself gets its own copy
# and cannot remove these guards through it.
_PACKAGE = "_hermetic_bootstrap"
_MODULES = ("_bootstrap_runtime.py", "blocker.py", "errors.py", "profiles.py")
_POLICY = "policy.json"

# Python reports an exception in sitecustomize and then runs the program
# anyway, so every failure here has to end the process itself.
_SITE_CUSTOMIZE = f'''\
"""Installs hermetic's guards. Generated for one run by hermetic."""


def _hermetic_boot():
    import json
    import os
    import shutil
    import sys

    here = os.path.dirname(os.path.abspath(__file__))
    policy = os.path.join(here, "{_POLICY}")
    with open(policy, encoding="utf-8") as f:
        flags = json.load(f)

    import {_PACKAGE}._bootstrap_runtime as runtime

    # Everything is in memory now. Child processes should not find these files,
    # and the launcher takes the missing policy as proof that this code ran.
    os.remove(policy)
    shutil.rmtree(here, ignore_errors=True)
    sys.path[:] = [p for p in sys.path if os.path.abspath(p) != here]
    inherited = os.environ.pop("PYTHONPATH", "").partition(os.pathsep)[2]
    if inherited:
        os.environ["PYTHONPATH"] = inherited

    runtime.activate(flags)


try:
    _hermetic_boot()
except BaseException as exc:
    import os
    import sys

    sys.stderr.write(f"hermetic: could not install guards: {{exc!r}}\\n")
    sys.stderr.flush()
    os._exit(1)
del _hermetic_boot
'''


def write_sitecustomize(flags: dict[str, Any]) -> str:
    """Write a temporary directory that installs guards when on PYTHONPATH."""
    site_dir = None
    try:
        site_dir = tempfile.mkdtemp(prefix="hermetic_site_")
        source = files("hermetic")
        guards = os.path.join(site_dir, _PACKAGE, "guards")
        os.makedirs(guards)
        contents = {name: source / name for name in _MODULES}
        for entry in (source / "guards").iterdir():
            if entry.name.endswith(".py"):
                contents[f"guards/{entry.name}"] = entry
        for name, entry in contents.items():
            with open(os.path.join(site_dir, _PACKAGE, name), "wb") as f:
                f.write(entry.read_bytes())
        for name, text in {
            f"{_PACKAGE}/__init__.py": "",
            _POLICY: json.dumps(flags),
            "sitecustomize.py": _SITE_CUSTOMIZE,
        }.items():
            with open(os.path.join(site_dir, name), "w", encoding="utf-8") as out:
                out.write(text)
        return site_dir
    except Exception as e:
        if site_dir:
            shutil.rmtree(site_dir, ignore_errors=True)
        raise BootstrapError(f"failed to write sitecustomize: {e}") from e


def guards_loaded(site_dir: str) -> bool:
    """Check whether an interpreter has consumed the policy in ``site_dir``."""
    return not os.path.exists(os.path.join(site_dir, _POLICY))
