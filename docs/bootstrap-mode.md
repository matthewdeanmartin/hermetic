# Bootstrap Mode

When the target you ask hermetic to run lives in a *different* Python
interpreter than hermetic itself — for example, a `pipx`-installed
console script — hermetic switches to **bootstrap mode**: it
re-launches the target under its own interpreter with a generated
`sitecustomize.py` that installs the same guards before any user
code runs.

You don't normally need to know about this. It just works. This
page exists for when it doesn't.

## When bootstrap mode triggers

After resolving the target name, hermetic compares its interpreter
to `sys.executable`:

| Resolved target's interpreter | Mode |
|---|---|
| Same as `sys.executable` (same `realpath`) | In-process |
| Different from `sys.executable` | Bootstrap |
| Target is `python`, `py.exe`, or any script with a Python shebang on PATH | Bootstrap (with the resolved interpreter) |

`pipx` installs each tool into its own venv, so a `pipx`-installed
target almost always triggers bootstrap mode when hermetic itself is
installed in the parent environment (or in a different `pipx` venv).

## How it works

1. Hermetic creates a temporary directory holding a `sitecustomize.py`,
   the selected policy as JSON, and a copy of its own guard modules under
   the private name `_hermetic_bootstrap`.
1. The directory is prepended to `PYTHONPATH`.
1. The target executable is launched (POSIX: `os.execve` —
   replaces the current process; Windows: `subprocess.run` then
   propagate exit code).
1. The target interpreter starts and imports `sitecustomize.py`
   automatically. It loads the guard modules, deletes the temporary
   directory, restores the original `PYTHONPATH`, and installs the guards.
1. The target's entry point runs as it normally would, now with
   guards active.

## Failing closed

Python itself reports an error in `sitecustomize` and then runs the
program anyway. Hermetic does not allow that:

- If the guards cannot be installed, the target is stopped with exit
  code `1` before any of its code runs.
- `-I`, `-E`, and `-S` tell Python to ignore `PYTHONPATH` or skip
  `sitecustomize`. Hermetic refuses to run a target with any of them,
  on the command line or in a script's shebang.
- On Windows, hermetic also checks after the run that the guards were
  loaded, and reports an error if they were not. Python's embeddable
  distribution, for example, ignores `PYTHONPATH`.

## Implications for the user

- The target sees a clean `sys.argv`: exactly the tokens after `--`.
- The target's exit code is propagated.
- `PolicyViolation` from the guards prints
  `hermetic: blocked action: ...` to stderr and exits with code `2`,
  via a custom `sys.excepthook` installed by the bootstrap.
- If the target catches a violation and finishes anyway, the exit code is
  still `2`. Pass `--lenient` to keep the target's own exit code.
- Processes launched by the target (if `--no-subprocess` is not set)
  **do not inherit the guards**. Set `--no-subprocess` if that matters.
- Hermetic's `sitecustomize` takes the place of any that the target
  environment has of its own.

## One implementation

The files copied into the target are the same ones that guard in-process
runs, so there is nothing to regenerate or keep in step. A target that uses
hermetic itself imports its own copy, and cannot remove the outer guards
through it.

## Platform differences

### POSIX

`os.execve` replaces the current process, giving the target the
same PID and seamless I/O handoff. Exit code propagation is
automatic.

### Windows

`os.execve` exists on Windows but is not a true process
replacement — it spawns and the parent exits, which breaks
Ctrl-C handling and exit-code propagation. Hermetic uses
`subprocess.run` instead and explicitly forwards the child's
return code. The behavior is almost indistinguishable from
POSIX `execve` for most users.

If the target executable is missing, hermetic exits with code
`127` (the conventional "command not found" code).

## Debugging bootstrap mode

Add `--trace` and you'll see guard installation messages from the
bootstrap in stderr just as you would in-process:

```bash
hermetic --no-network --trace -- some-pipx-tool --foo
```

If something looks wrong:

1. Check that the target's interpreter has read access to the
   temp directory.
1. Check that the target isn't overriding `PYTHONPATH` itself.
1. Check that the target's Python distribution does not disable
   `sitecustomize`.

## Limitations

- Children of the bootstrapped process do **not** inherit guards. Combine
  with `--no-subprocess` to prevent guarded targets from spawning
  unguarded children.
- `.pth` files in the target's environment run before `sitecustomize`, and
  so before the guards.
