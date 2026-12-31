# hermetic

hermetic restricts selected Python APIs for unit tests and semi-trusted code, such as plugins or generated scripts.
It can make accidental network, subprocess, and filesystem use fail loudly.

Run a python tool, or your application with certain APIs disabled, such as network or subprocess.

This is a guard rail, not a security boundary against targeted hostile code. Code running in the same interpreter
can bypass the restrictions. See the [threat model](docs/threat-model.md) before relying on it.

## Usage

### Programmatic API

You can use `hermetic` directly in your Python code via the `hermetic_blocker` context manager or the `@with_hermetic`
decorator.

#### Decorator

The `@with_hermetic` decorator is the easiest way to apply guards to an entire function.

```python
from hermetic import with_hermetic
import requests


@with_hermetic(block_network=True, allow_domains=["api.internal.com"])
def process_data():
    # This will fail because all network access is blocked by default.
    # requests.get("https://example.com") # --> raises PolicyViolation

    # This is allowed because the domain is on the allow-list.
    return requests.get("https://api.internal.com/data")


process_data()
```

#### Context Manager

For more granular control, use the `hermetic_blocker` context manager.

```python
from hermetic import hermetic_blocker
import os


def check_system():
    # Subprocesses are allowed here
    os.system("echo 'Checking system...'")

    with hermetic_blocker(block_subprocess=True):
        # Inside this block, os.system() would raise a PolicyViolation
        print("Running in a sandboxed context.")
        os.system("echo 'This will fail.'")  # --> raises PolicyViolation

    # Subprocesses are allowed again
    os.system("echo 'Exited sandbox.'")


check_system()
```

### Pytest

Installing hermetic adds a pytest plugin, inactive until configured:

```toml
[tool.pytest.ini_options]
hermetic_block = ["network", "subprocess"]
hermetic_allow_localhost = true
```

Or mark single tests with `@pytest.mark.hermetic(block_network=True)`. A test fails even if the code under test
swallowed the violation. See [Testing Patterns](docs/testing.md).

## Where could this work?

There are APIs you don't need but an application or 3rd party library you depend on needs. So you block them.

The 3rd party library must be unaware of hermetic or monkeypatching. An audit hook covers most APIs that were
imported before hermetic, but it is still best to start hermetic early. Then use of the banned API is blocked and the whole app stops.

In unit tests without an adversarial relationship, blocking network APIs helps catch unexpected network side effects.

## Is this defeatable?

Yes, by many routes. Native code, undoing a monkey patch, emptying the audit hook's state, bringing along a vendorized copy of APIs,
and so on.

This is "envelope instead of postcard" level security. This is "lock your door with standard key that can be picked with
a $5 purchase on Ebay" level security.

For hostile code, use an isolation boundary outside the Python process. See the [threat model](docs/threat-model.md).

## Prior Art

This technique of monkey-patching for isolation is well-established, particularly in the testing ecosystem.

- [pytest-socket](https://pypi.org/project/pytest-socket/): Disables sockets during tests.
- [pytest-network](https://pypi.org/project/pytest-network/): Disables networking during tests.

For stronger sandboxing, consider:

- [pysandbox](https://github.com/vstinner/pysandbox): Uses Linux `seccomp` for kernel-level syscall filtering.
- [RestrictedPython](https://pypi.org/project/RestrictedPython/): Rewrites Python AST to enforce constraints.
- [Docker](https://www.docker.com/): OS-level virtualization.

### Command-Line Interface

Use the `hermetic` command to run any Python console script, separating its arguments with `--`.

**Syntax**: `hermetic [flags] -- <command> [command_args]`

#### Common Flags:

- `--no-network`: Disable all network activity.
- `--allow-localhost`: Allows network connections to localhost (used with `--no-network`).
- `--allow-domain <domain>`: Allows connections to a specific domain (repeatable).
- `--no-subprocess`: Disable creating new processes.
- `--fs-readonly[=/path/to/root]`: Make the filesystem read-only. Optionally, restrict all reads to be within the
  specified root directory.
- `--no-environment`: Disable environment variable reads and mutations.
- `--no-code-exec`: Disable `eval`, `exec`, `compile`, and `runpy` execution helpers.
- `--deny-import <module>`: Deny importing a module or package prefix (repeatable).
- `--no-interpreter-mutation`: Disable `sys.path`, `cwd`, and `site` mutation surfaces.
- `--block-native`: Block imports of native C extensions.
- `--profile <name>`: Apply a pre-configured profile (e.g., `block-all`).
- `--trace`: Print a message to stderr when an action is blocked.
- `--lenient`: Keep the target's exit status if it caught a blocked action itself. Otherwise hermetic exits with 2.

#### CLI Examples:

**Block a network call from a Python script:**

```bash
$ hermetic --no-network -- python -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:9/")'

hermetic: blocked action: network disabled
```

**Run a script in a read-only filesystem where it can only read from `./sandbox`:**

```bash
$ hermetic --fs-readonly=./sandbox -- python my_script.py

# my_script.py will raise PolicyViolation if it tries to read outside ./sandbox
# or write anywhere.
```

**Apply the `block-all` profile to enable the available guards:**

```bash
$ hermetic --profile block-all -- my_analyzer.py --input data.csv
```

## Project Links

- [Homepage](https://matthewdeanmartin.github.io/hermetic/)
- [GitHub](https://github.com/matthewdeanmartin/hermetic)
- [PyPI](https://pypi.org/project/hermetic-seal/)
- [Documentation](https://hermetic.readthedocs.io/en/latest/)
- [Bug Tracker](https://github.com/matthewdeanmartin/hermetic/issues)
- [Change Log](https://github.com/matthewdeanmartin/hermetic/blob/main/CHANGELOG.md)
