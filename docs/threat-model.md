# Threat Model

Hermetic is a **userspace, in-process Python sandbox**. It is not a
security boundary. This page exists so you can decide whether
hermetic fits your problem before you depend on it.

## What hermetic is good for

- **Yourself.** Guaranteeing that a unit test really is hermetic —
  even on a developer laptop where the API is offline anyway, even
  in CI where the network policy might be looser than you assume.
  The test fails loudly when something tries to phone home.
- **Poorly-behaved-but-not-malicious plugins.** A library you
  depend on that decides to fetch a remote schema, or write
  `.cache/` into `$HOME`, or shell out to `git` when you didn't ask
  it to. Hermetic catches these and tells you which API the library
  reached for.
- **Poorly-behaved-but-not-malicious LLMs.** The agent you handed a
  Python interpreter that decides "I'll just `pip install` that
  real quick" or fetches a URL outside its allow-list.
- **Defense in depth** alongside a real sandbox (container,
  `seccomp`, `gVisor`). Hermetic catches policy violations earlier
  and with better error messages than the kernel, which makes
  debugging much faster.

## What hermetic is *not* good for

- **A determined attacker** with arbitrary Python code execution
  inside your interpreter. They can bypass hermetic. See "known
  bypass classes" below.
- **Sandboxing untrusted user input.** If you're tempted to use
  hermetic to safely `eval()` user-supplied Python, **don't**. Use
  a real sandbox.
- **Running known-malicious code.** Anything written specifically
  to defeat hermetic will defeat it. The escape hatches are well
  understood and documented.

## Assumed attacker capabilities

Inside the same interpreter, hermetic assumes the attacker can:

- Call any Python API.
- Read process memory by ordinary Python means
  (`gc.get_objects()`, `inspect`, `__dict__` walking).
- Import any installed module.
- Write files anywhere `--fs-readonly` doesn't cover.

Hermetic assumes the attacker **cannot**:

- Produce machine code from scratch.
- Escape Python's bytecode VM via memory corruption.
- Modify the interpreter binary on disk.

If your attacker has the second or third capability, no userspace
guard helps anyway.

## Known bypass classes

Honest enumeration of what hermetic does not stop. Most are
mitigated to some degree but not eliminated.

### Native code / FFI

- **Direct `ctypes` calls** — fully mitigated only when
  `--block-native` is on. Without it, ten lines of `ctypes` reach
  `system(3)` directly.
- **Already-loaded native extensions** — once a `.so` / `.pyd` is
  in memory, hermetic can't evict it. `--block-native` prevents
  *new* native loads.
- **`_ctypes` private internals** — library loading and symbol lookup raise
  audit events and are blocked, but the module is not covered
  exhaustive. Determined code can rebuild `CDLL` from
  `_ctypes._SimpleCData` plus `_FuncPtr`.

### Captured references

- Code that did `from socket import socket` (or `from subprocess import Popen`, etc.) **before hermetic installed**
  keeps the original callable, because monkey-patches replace the name on the source module and nothing else.
- Mitigation: a CPython [audit hook](https://docs.python.org/3/library/sys.html#sys.addaudithook) underneath the
  monkey-patches. CPython reports network, process, file, `ctypes`, and unpickling operations to it at the operation
  itself, whichever reference was used to get there.
- Still open: operations with no audit event, such as reading an `os.environ` that was captured earlier, or calling a
  captured `eval`.

### Patch removal

- Calling `hermetic.guards.uninstall_all()` removes the guards unless they are sealed. With `--seal` / `sealed=True` it
  does nothing.
- Python offers no way to remove an audit hook, but the hook consults ordinary Python objects to decide what to block.
  Code that reaches into `hermetic.guards.audit` can empty them. Sealing does not prevent that.
  See [Sealed Mode](sealed-mode.md).

### Network: residual surface

- **Shared addresses** — connections are made to IP addresses, so
  `--allow-domain` permits the addresses that an allowed name resolved to.
  Any other site on the same address (common with CDNs) is reachable too.
- **DNS-over-HTTPS through an allow-listed domain** — out of
  scope. If you allow a CDN that fronts a public DoH resolver,
  any host is reachable by name.
- **Bind for inbound exfil** — partially mitigated; binds to
  non-loopback interfaces are denied when `--no-network` is on.

### Subprocess: residual surface

- **C extensions that call `CreateProcessW` / `fork(2)` directly**
  — the Python-visible primitives `_winapi.CreateProcess` (Windows)
  and `_posixsubprocess.fork_exec` (POSIX) are patched, but a
  third-party native extension that links the syscall directly
  bypasses Python entirely. `--block-native` mitigates by
  preventing such an extension from loading.
- **`pty.fork`** — patched. `os.fork` — patched. `os.forkpty` —
  patched. `posix.fork` (the C-level alias) — not patched
  separately; `os.fork` patching covers most callers.

### Filesystem: residual surface

- **Symlink TOCTOU** — between `realpath` and `open`, an attacker
  with write access could swap a symlink. Not mitigated.
- **`scandir`/`listdir` outside the root** — the *open path* is
  constrained, but directory listings may reveal the existence
  of out-of-root files. Their *contents* are still protected.

## Defense-in-depth recipe

If you have an actual untrusted-code problem, layer:

1. **OS sandbox** (container, `gVisor`, Windows Sandbox, AppArmor,
   `seccomp`). This is the actual security boundary.
1. **Hermetic with `--seal`** inside the sandbox. Loud failures,
   readable error messages, fast feedback.
1. **A capability-passing protocol** at the interface — give the
   tool what it needs, not access to what it might need.

If you have an "accidental side-effects" problem, hermetic alone is
fine.

## Reading further

- `spec/COPILOT_SAYS.md` in the repo — an earlier security review.
- `exploits/` directory — concrete bypass demonstrations.
- [Security](security.md) page — reporting and disclosure policy.
- [Sealed Mode](sealed-mode.md) — opt-in irreversible install.
