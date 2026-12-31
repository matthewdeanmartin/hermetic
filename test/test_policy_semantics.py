"""Nesting, decorators, strictness, and features that must keep working."""

from __future__ import annotations

import asyncio
import collections
import dataclasses
import os
import socket
import ssl
import subprocess
import sys

import pytest

from hermetic import BlockConfig, PolicyViolation
from hermetic import blocker as blocker_mod
from hermetic import hermetic_blocker, with_hermetic
from hermetic.guards import _remove_all, uninstall_all


def _guarded() -> bool:
    return socket.socket.__name__ == "GuardedSocket"


@pytest.fixture
def server():
    with socket.create_server(("127.0.0.1", 0)) as listening:
        yield listening.getsockname()


# ---- nesting only tightens ----


@pytest.mark.parametrize("inner", [{}, {"block_network": True}])
def test_inner_block_cannot_allow_localhost(server, inner):
    with (
        hermetic_blocker(block_network=True),
        hermetic_blocker(allow_localhost=True, **inner),
        pytest.raises(PolicyViolation),
    ):
        socket.create_connection(server, timeout=5)


def test_nested_allow_lists_are_intersected():
    outer = BlockConfig(block_network=True, allow_domains=["a.com", "b.com"])
    inner = BlockConfig(block_network=True, allow_domains=["api.a.com", "c.com"])
    assert outer.tightened_by(inner).allow_domains == ["api.a.com"]
    assert inner.tightened_by(outer).allow_domains == ["api.a.com"]


def test_nested_roots_must_all_contain_the_path(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for folder in (a, b):
        folder.mkdir()
        (folder / "f").write_text("x")
    with hermetic_blocker(fs_readonly=True, fs_root=str(a)):
        with hermetic_blocker(fs_readonly=True, fs_root=str(tmp_path)):
            (a / "f").read_text()
            with pytest.raises(PolicyViolation):
                (b / "f").read_text()
        with hermetic_blocker(fs_readonly=True, fs_root=str(b)):
            for folder in (a, b):
                with pytest.raises(PolicyViolation):
                    (folder / "f").read_text()


# ---- sealing ----


@pytest.fixture
def unseal():
    yield
    blocker_mod._SEALED = False
    blocker_mod._ACTIVE_CONFIGS.clear()
    _remove_all()


@pytest.mark.usefixtures("unseal")
def test_sealed_survives_uninstall_all_and_can_tighten(tmp_path):
    (tmp_path / "f").write_text("x")
    inside = tmp_path / "inside"
    inside.mkdir()
    with hermetic_blocker(block_network=True, fs_readonly=True, sealed=True):
        uninstall_all()
        assert _guarded()
    assert _guarded()
    (tmp_path / "f").read_text()
    with hermetic_blocker(fs_readonly=True, fs_root=str(inside)):
        pass
    with pytest.raises(PolicyViolation):
        (tmp_path / "f").read_text()


# ---- decorators ----


def test_decorated_coroutine_is_guarded_while_it_runs():
    @with_hermetic(block_network=True)
    async def work():
        await asyncio.sleep(0)
        return _guarded()

    assert asyncio.run(work()) is True
    assert not _guarded()


def test_decorated_generator_is_guarded_and_forwards_send():
    @with_hermetic(block_network=True)
    def work():
        got = yield _guarded()
        yield got

    gen = work()
    assert next(gen) is True
    assert gen.send("hi") == "hi"
    gen.close()
    assert not _guarded()


def test_decorated_async_generator_forwards_send_and_throw():
    @with_hermetic(block_network=True)
    async def work():
        got = yield _guarded()
        try:
            yield got
        except KeyError:
            yield "caught"

    async def drive():
        gen = work()
        assert await gen.asend(None) is True
        assert await gen.asend("hi") == "hi"
        assert await gen.athrow(KeyError()) == "caught"
        assert [x async for x in gen] == []

    asyncio.run(drive())
    assert not _guarded()


def test_recursion_releases_every_guard():
    @with_hermetic(block_network=True)
    def countdown(n):
        return countdown(n - 1) if n else _guarded()

    assert countdown(3) is True
    assert not _guarded()
    assert blocker_mod._ACTIVE_CONFIGS == []


# ---- swallowed violations ----


def _swallow():
    try:
        socket.create_connection(("example.com", 80))
    except Exception:
        return "default"


def test_violations_are_recorded_even_when_swallowed():
    with hermetic_blocker(block_network=True) as guard:
        assert _swallow() == "default"
    assert [(v.guard, v.target) for v in guard.violations] == [
        ("network", "example.com")
    ]


def test_strict_raises_on_exit():
    with (
        pytest.raises(PolicyViolation, match="example.com"),
        hermetic_blocker(block_network=True, strict=True),
    ):
        _swallow()
    assert not _guarded()


def test_strict_does_not_mask_another_exception():
    with pytest.raises(KeyError), hermetic_blocker(block_network=True, strict=True):
        _swallow()
        raise KeyError


# ---- things the guards must not break ----


def test_allowed_domain_can_be_connected_to(server):
    with hermetic_blocker(block_network=True, allow_domains=["localhost"]):
        # Resolves to an address that is only allowed because of its name.
        socket.create_connection(("localhost", server[1]), timeout=5).close()
        with pytest.raises(PolicyViolation):
            socket.create_connection(("example.com", 80))


def test_allowed_domain_that_resolves_to_metadata_is_denied(monkeypatch):
    answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answer)
    with (
        hermetic_blocker(block_network=True, allow_domains=["evil.example"]),
        pytest.raises(PolicyViolation, match="169.254"),
    ):
        socket.create_connection(("evil.example", 80), timeout=1)


def test_mapped_metadata_address_is_denied():
    domains = ["::ffff:169.254.169.254"]
    with (
        hermetic_blocker(block_network=True, allow_domains=domains),
        pytest.raises(PolicyViolation),
    ):
        socket.create_connection(("::ffff:169.254.169.254", 80), timeout=1)


def test_tls_is_available_when_some_peer_is_allowed():
    context = ssl.create_default_context()
    with hermetic_blocker(block_network=True, allow_localhost=True):
        context.wrap_socket(socket.socket(), server_hostname="localhost").close()


def test_asyncio_loop_runs_without_network():
    async def work():
        return 1

    with hermetic_blocker(block_network=True):
        assert asyncio.run(work()) == 1


def test_sendto_with_flags():
    with (
        hermetic_blocker(block_network=True, allow_localhost=True),
        socket.socket(type=socket.SOCK_DGRAM) as sock,
    ):
        assert sock.sendto(b"x", 0, ("127.0.0.1", 9)) == 1
        with pytest.raises(PolicyViolation):
            sock.sendto(b"x", 0, ("192.0.2.1", 9))


def test_os_open_returns_a_descriptor():
    with hermetic_blocker(fs_readonly=True):
        fd = os.open(__file__, os.O_RDONLY)
        assert os.read(fd, 3) == b'"""'
        os.close(fd)


def test_bytes_path_cannot_leave_the_root(tmp_path, monkeypatch):
    (tmp_path / "secret").write_text("x")
    inside = tmp_path / "inside"
    inside.mkdir()
    monkeypatch.chdir(inside)
    with (
        hermetic_blocker(fs_readonly=True, fs_root="."),
        pytest.raises(PolicyViolation),
    ):
        open(os.fsencode(tmp_path / "secret"))


def test_root_may_be_a_whole_drive():
    drive = os.path.splitdrive(os.path.realpath(__file__))[0] + os.sep
    with hermetic_blocker(fs_readonly=True, fs_root=drive):
        open(__file__).close()


def test_popen_is_still_a_class():
    with hermetic_blocker(block_subprocess=True):
        assert subprocess.Popen[bytes]

        class Sub(subprocess.Popen):
            pass

        with pytest.raises(PolicyViolation):
            Sub([sys.executable])


def test_interpreter_guard_allows_package_imports(tmp_path, monkeypatch):
    package = tmp_path / "hermetic_probe_pkg"
    (package / "sub").mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "sub" / "__init__.py").write_text("X = 1")
    monkeypatch.syspath_prepend(tmp_path)
    with hermetic_blocker(block_interpreter_mutation=True):
        import hermetic_probe_pkg.sub

        assert hermetic_probe_pkg.sub.X == 1


def test_exec_guard_ignores_a_spoofed_module_name():
    namespace = {"__name__": "importlib.fake"}
    exec("def run(): exec('1')", namespace)
    with hermetic_blocker(block_code_exec=True), pytest.raises(PolicyViolation):
        namespace["run"]()


def test_exec_guard_allows_dataclass_and_namedtuple():
    with hermetic_blocker(block_code_exec=True):

        @dataclasses.dataclass
        class Point:
            x: int

        assert Point(1) == Point(1)
        assert collections.namedtuple("Pair", "a b")(1, 2).b == 2
