"""Run the plugin in a separate pytest process, as a project would."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

TESTS = """
import socket
import pytest
from hermetic import PolicyViolation

def connect():
    socket.create_connection(("192.0.2.1", 80), 1)

def swallow():
    try:
        connect()
    except Exception:
        pass
"""


@pytest.fixture
def suite(tmp_path):
    def run(body, ini="", **outcomes):
        (tmp_path / "pytest.ini").write_text(f"[pytest]\n{ini}\n")
        (tmp_path / "test_it.py").write_text(TESTS + body)
        env = {**os.environ, "PYTEST_ADDOPTS": ""}
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-p", "no:sugar", "--strict-markers", "."],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        for name, count in outcomes.items():
            assert f"{count} {name}" in done.stdout, done.stdout + done.stderr
        return done

    return run


def test_inactive_by_default(suite):
    suite("def test(): assert socket.socket.__name__ == 'socket'", passed=1)


def test_marker_guards_and_fails_on_swallowed(suite):
    # test_direct catches the violation too. The plugin cannot know that this
    # was deliberate, which is what hermetic_violations.clear() is for.
    done = suite(
        """
@pytest.mark.hermetic(block_network=True)
def test_direct():
    with pytest.raises(PolicyViolation):
        connect()

@pytest.mark.hermetic(block_network=True)
def test_swallowed(): swallow()

@pytest.mark.hermetic(block_network=True, strict=False)
def test_swallowed_ok(): swallow()

@pytest.mark.hermetic(block_network=True)
def test_expected(hermetic_violations):
    swallow()
    assert hermetic_violations[0].guard == "network"
    hermetic_violations.clear()
""",
        passed=2,
        failed=2,
    )
    assert "blocked action caught" in done.stdout


def test_ini_guards_every_test_body_but_not_fixtures(suite):
    suite(
        """
@pytest.fixture
def unguarded():
    assert socket.socket.__name__ == 'socket'
    yield
    assert socket.socket.__name__ == 'socket'

def test_guarded(unguarded): assert socket.socket.__name__ == 'GuardedSocket'

@pytest.mark.no_hermetic
def test_opt_out(): assert socket.socket.__name__ == 'socket'

@pytest.mark.hermetic(allow_localhost=True)
def test_marker_overrides():
    with socket.create_server(("127.0.0.1", 0)) as s:
        socket.create_connection(s.getsockname()).close()
""",
        ini="hermetic_block = network",
        passed=3,
    )


@pytest.mark.parametrize("ini", ["hermetic_block = nework", "hermetic_profile = nope"])
def test_bad_settings_are_usage_errors(suite, ini):
    assert suite("def test(): pass", ini=ini).returncode == 4
