# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-31
### Added
- Python 3.15 support.
- An audit hook underneath the monkeypatches, which also blocks references captured before the guard was installed, `_socket`, `io.FileIO`, `sqlite3`, already-imported `pickle` and `ctypes`, and the Windows asyncio event loop.
- Pytest plugin with `hermetic` and `no_hermetic` markers, `hermetic_*` ini options, and a `hermetic_violations` fixture.
- Blockers record every blocked action in `violations`, and `strict=True` raises on exit if the guarded code swallowed one.
- `BlockConfig` and `PolicyViolation` can be imported from `hermetic`, and the package ships its type information.

### Changed
- Requires Python 3.11 or newer; Python 3.9-3.10 are no longer supported.
- **Breaking:** nested blockers can only tighten the policy. Allow-lists and `fs_root` are intersected, so an inner `allow_localhost` or `allow_domains` no longer opens a hole in an outer block.
- **Breaking:** targets started with Python's `-I`, `-E` or `-S` are refused, because those options silently skipped the guards.
- `socket.socketpair` is allowed under the network guard, since it only connects a process to itself and asyncio needs it.
- Bootstrap mode runs the same guard modules as in-process mode instead of a second, separately maintained copy.

### Fixed
- `with_hermetic` on `async def` functions and generators guarded only their creation, leaving the body unprotected.
- `--allow-domain` blocked the connection after resolving the name, and TLS was always refused, so no allowed domain was reachable.
- A failure while installing guards in another interpreter now stops the target instead of running it unguarded.
- `uninstall_all()` removed sealed guards.
- `bytes` paths could be read from outside `fs_root`.
- Recursive calls to a decorated function left the guards installed permanently.
- Guards no longer break `asyncio.run`, package imports under `--no-interpreter-mutation`, dataclasses under `--no-code-exec`, `os.open`, `sendto` with flags, `subprocess.Popen[bytes]`, or an `fs_root` that is a whole drive.
- In-process console scripts that return an error message exit with 1, and Windows paths to an interpreter are accepted as targets.

### Removed
- Removed lenient exit. The CLI exits with 2 whenever an action was blocked, even if the target caught the exception. Pass `--lenient` for the previous behaviour.

## [1.0.0] - 2026-05-30
### Changed
- homogenized language on no vs block

### Added
- Pickle block

### Fixed
- Forwarded `sealed` into bootstrap-mode flag serialization so foreign interpreter launches no longer silently drop sealed mode.
- Restored bootstrap guard parity for the hardened network, subprocess, and filesystem surfaces, including the missing socket, process-spawn, `io.open`, and `shutil` protections.
- Sent in-process trace output to stderr so traced guard failures no longer pollute wrapped command stdout and now match bootstrap mode.
- Removed dead `_REFCOUNT` bookkeeping from `hermetic.blocker` and updated the related tests to rely on active policy state instead.

## [0.2.0] - 2026-04-29
### Added
- Environment guard via --no-environment / --no-env and block_environment=True to block environment reads and mutations.
- Dynamic code execution guard via --no-code-exec and block_code_exec=True to block eval, exec, compile() calls, and runpy execution helpers while still allowing normal imports.
- Generic import policy guard via repeated --deny-import and deny_imports=[...] to block selected modules and package prefixes.
- Interpreter mutation guard via --no-interpreter-mutation and block_interpreter_mutation=True to block os.chdir, site.addsitedir, and mutation of import-resolution state such as sys.path.
- Documentation and tests for the new guard surfaces, and updated bootstrap generation so the new guards are available in bootstrap mode too.

## [0.1.0] - 2025-10-21
### Added
- Initial set of guards for subprocess, native code, filesystem, and network.
- Envelope for running commands without network access.

[2.0.0]: https://github.com/matthewdeanmartin/hermetic/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/matthewdeanmartin/hermetic/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/matthewdeanmartin/hermetic/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/matthewdeanmartin/hermetic/releases/tag/v0.1.0
