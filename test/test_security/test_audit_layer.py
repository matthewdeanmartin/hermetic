"""Bypasses that monkeypatching misses and the audit hook catches."""

from __future__ import annotations

import _socket
import asyncio
import ctypes
import io
import os
import pickle
import sqlite3
import sys
import threading
from socket import create_server, socket
from subprocess import Popen

import pytest

from hermetic import PolicyViolation, hermetic_blocker

native_os = sys.modules[os.name]


class _Unpickles:
    """Runs a callable when unpickled."""

    def __reduce__(self):
        return (print, ("executed",))


@pytest.fixture
def server():
    with create_server(("127.0.0.1", 0)) as listening:
        yield listening.getsockname()


@pytest.mark.parametrize("make", [socket, _socket.socket])
def test_socket_class_captured_before_guard(server, make):
    sock = make()
    with (
        hermetic_blocker(block_network=True),
        pytest.raises(PolicyViolation, match="connect"),
    ):
        sock.connect(server)
    sock.close()


def test_asyncio_connection_to_ip_literal(server):
    async def connect():
        await asyncio.open_connection(*server)

    with (
        hermetic_blocker(block_network=True),
        pytest.raises(PolicyViolation, match="connect"),
    ):
        asyncio.run(connect())


def test_popen_captured_before_guard():
    with (
        hermetic_blocker(block_subprocess=True),
        pytest.raises(PolicyViolation, match="subprocess"),
    ):
        Popen([sys.executable, "-V"])


def test_file_writes_that_skip_open(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("x")
    with hermetic_blocker(fs_readonly=True):
        for attempt in (
            lambda: io.FileIO(str(victim), "w"),
            lambda: native_os.remove(str(victim)),
            lambda: native_os.mkdir(str(tmp_path / "new")),
            lambda: sqlite3.connect(tmp_path / "new.db"),
        ):
            with pytest.raises(PolicyViolation):
                attempt()
    assert [p.name for p in tmp_path.iterdir()] == ["victim"]
    assert victim.read_text() == "x"


def test_sqlite_reads_still_work(tmp_path):
    path = tmp_path / "data.db"
    with sqlite3.connect(path) as db:
        db.execute("create table t(x)")
    db.close()
    with hermetic_blocker(fs_readonly=True):
        sqlite3.connect(":memory:").close()
        db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        assert db.execute("select count(*) from t").fetchone() == (0,)
        db.close()


def test_pickle_imported_before_guard():
    payload = pickle.dumps(_Unpickles())
    with (
        hermetic_blocker(block_code_exec=True),
        pytest.raises(PolicyViolation, match="pickle"),
    ):
        pickle.loads(payload)


def test_ctypes_class_captured_before_guard():
    cdll = ctypes.CDLL
    with (
        hermetic_blocker(block_native=True),
        pytest.raises(PolicyViolation, match="ctypes"),
    ):
        cdll("kernel32" if os.name == "nt" else None)


def test_hook_is_silent_once_guards_are_gone(tmp_path):
    with hermetic_blocker(fs_readonly=True, block_network=True):
        pass
    io.FileIO(str(tmp_path / "x"), "w").close()


def test_no_gap_for_other_threads_while_nesting(server):
    """Entering an inner block must not drop the outer one, even briefly."""
    escaped = []
    done = threading.Event()

    def hammer():
        while not done.is_set():
            sock = _socket.socket()
            try:
                sock.connect(server)
                escaped.append(1)
            except PolicyViolation:
                pass
            finally:
                sock.close()

    with hermetic_blocker(block_network=True):
        thread = threading.Thread(target=hammer)
        thread.start()
        for _ in range(50):
            with hermetic_blocker(block_subprocess=True):
                pass
        done.set()
        thread.join()
    assert not escaped
