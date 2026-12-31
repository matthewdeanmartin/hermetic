# hermetic/guards/network.py
"""Guards that block outbound networking and unsafe bind targets."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
import ssl
import sys
from collections.abc import Iterable
from typing import Any

from . import audit
from ._common import is_trusted, trusted, violation

# State
_originals: dict[str, Any] = {}
_installed = False

# Which hostnames each address was resolved from. Connections are made to
# addresses, so an allow-list of names needs this to recognise them. It outlives
# a single install because nested blockers reinstall the guard; entries only
# matter while one of their hostnames is allowed by the current policy.
_resolved: dict[str, set[str]] = {}

# Deny well-known cloud metadata endpoints even if DNS allowed.
# IPv6 forms and link-local SLAAC variants included — AWS IMDSv2 supports
# IPv6 at fd00:ec2::254; the IPv4 metadata IP also has an IPv6-mapped form.
_METADATA_HOSTS: set[str] = {
    "169.254.169.254",  # AWS/Azure/OpenStack/DigitalOcean metadata
    "metadata.google.internal",  # GCP
    "metadata",  # short-form GCP alias when search-domain matches
    "fd00:ec2::254",  # AWS IMDSv2 IPv6
    "fe80::a9fe:a9fe",  # link-local SLAAC variant
    "100.100.100.200",  # Alibaba Cloud metadata
}

_LOCALHOST = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}  # nosec


def _normalize_host(host: str) -> str:
    """Normalize a hostname or IP literal for policy checks."""
    name = (host or "").strip().lower().rstrip(".")
    try:
        address = ipaddress.ip_address(name.split("%", 1)[0])
    except ValueError:
        return name
    # ::ffff:127.0.0.1 is 127.0.0.1 as far as policy is concerned.
    return str(getattr(address, "ipv4_mapped", None) or address)


def _is_loopback(host: str) -> bool:
    """Check whether a normalized host only reaches this machine."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _domain_matches(host: str, domain: str) -> bool:
    """Check whether a host is equal to or inside an allowed domain."""
    h = _normalize_host(host)
    d = _normalize_host(domain)
    return bool(d) and (h == d or h.endswith(f".{d}"))


def intersect_domains(first: Iterable[str], second: Iterable[str]) -> list[str]:
    """Return the domains that both allow-lists permit."""
    a, b = list(first), list(second)
    both = [d for d in a if any(_domain_matches(d, other) for other in b)]
    both += [d for d in b if any(_domain_matches(d, other) for other in a)]
    return list(dict.fromkeys(both))


def _host_from(addr: Any) -> str:
    """Extract the host component from a socket-style address."""
    try:
        host = addr[0] if isinstance(addr, (tuple, list)) and addr else addr
        if isinstance(host, (bytes, bytearray)):
            return bytes(host).decode("ascii", "replace")
        return str(host)
    except Exception:
        return ""


def _remember(host: Any, addresses: Iterable[Any]) -> None:
    """Record the addresses that an allowed hostname resolved to."""
    name = _normalize_host(_host_from(host))
    for address in addresses:
        _resolved.setdefault(_normalize_host(str(address)), set()).add(name)


def install(
    *, allow_localhost: bool, allow_domains: Iterable[str], trace: bool = False
) -> None:
    """Patch networking APIs while keeping `socket.socket` subclassable."""
    global _installed
    if _installed:
        return
    _installed = True

    allowed = {d.lower().strip() for d in allow_domains if d}

    # Save originals
    _originals["socket_cls"] = socket.socket
    _originals["SocketType"] = getattr(socket, "SocketType", None)
    _originals["create_connection"] = socket.create_connection
    _originals["getaddrinfo"] = socket.getaddrinfo
    _originals["gethostbyname"] = socket.gethostbyname
    _originals["gethostbyname_ex"] = socket.gethostbyname_ex
    _originals["wrap_socket"] = ssl.SSLContext.wrap_socket
    if hasattr(socket, "socketpair"):
        _originals["socketpair"] = socket.socketpair
    if hasattr(socket, "fromfd"):
        _originals["fromfd"] = socket.fromfd
    if hasattr(socket, "fromshare"):
        _originals["fromshare"] = socket.fromshare

    def _trace(msg: str) -> None:
        """Emit a trace message when network access is blocked."""
        if trace:
            print(f"[hermetic] {msg}", file=sys.stderr, flush=True)

    def _is_allowed(host: str) -> bool:
        """Check whether a host is permitted by the current network policy."""
        h = _normalize_host(host)
        if h in _METADATA_HOSTS:
            return False
        if allow_localhost and (h in _LOCALHOST or _is_loopback(h)):
            return True
        names = {h} | _resolved.get(h, set())
        return any(_domain_matches(name, d) for name in names for d in allowed)

    def _check(api: str, address: Any) -> None:
        """Reject traffic to an address outside the policy."""
        host = _host_from(address)
        if is_trusted() or _is_allowed(host):
            return
        _trace(f"blocked socket.{api} host={host} reason=no-network")
        raise violation(
            f"network disabled: {api}({host})", guard="network", target=host
        )

    def _check_dns(api: str, host: Any) -> None:
        """Reject lookups of a name outside the policy."""
        name = _host_from(host)
        if is_trusted() or _is_allowed(name):
            return
        _trace(f"blocked socket.{api} host={name} reason=no-network")
        raise violation(f"network disabled: DNS({name})", guard="network", target=name)

    def _check_bind(address: Any) -> None:
        """Allow only loopback bind targets."""
        # Inbound listeners on a real interface let an attacker exfiltrate
        # by waiting for a peer to connect in. Permit only loopback; reject
        # wildcards (0.0.0.0, ::, "") which would expose the listener on
        # every interface.
        host = _host_from(address)
        if is_trusted() or _is_loopback(_normalize_host(host)):
            return
        _trace(f"blocked socket.bind host={host} reason=no-network")
        raise violation(f"network disabled: bind({host})", guard="network", target=host)

    _socket_base: Any = _originals["socket_cls"]

    class GuardedSocket(_socket_base):  # type: ignore[misc]
        """Socket subclass that enforces the active network policy."""

        def connect(self, address: Any) -> Any:
            """Permit allowed outbound connections and reject the rest."""
            _check("connect", address)
            return super().connect(address)

        def connect_ex(self, address: Any) -> int:
            """Mirror `connect_ex` while denying disallowed destinations."""
            host = _host_from(address)
            if is_trusted() or _is_allowed(host):
                return int(super().connect_ex(address))
            _trace(f"blocked socket.connect_ex host={host} reason=no-network")
            # Report failure the way connect_ex does, but still record it.
            violation(
                f"network disabled: connect_ex({host})", guard="network", target=host
            )
            return errno.EACCES

        def sendto(self, data: Any, *args: Any) -> Any:
            """Permit datagram sends only to allowed destinations."""
            # sendto(data, address) or sendto(data, flags, address)
            if args:
                _check("sendto", args[-1])
            return super().sendto(data, *args)

        def bind(self, address: Any) -> Any:
            """Permit binds only on loopback-style interfaces."""
            _check_bind(address)
            return super().bind(address)

        if hasattr(_socket_base, "sendmsg"):

            def sendmsg(
                self,
                buffers: Any,
                ancdata: Any = (),
                flags: int = 0,
                address: Any = None,
            ) -> Any:
                """Permit `sendmsg` only for allowed destinations."""
                # No address: the socket is connected, and connect was checked.
                if address is not None:
                    _check("sendmsg", address)
                return super().sendmsg(buffers, ancdata, flags, address)

    def create_connection_guard(address: Any, *a: Any, **k: Any) -> Any:
        """Guard `socket.create_connection` with the active network policy."""
        _check("create_connection", address)
        return _originals["create_connection"](address, *a, **k)

    def getaddrinfo_guard(host: Any, *a: Any, **k: Any) -> Any:
        """Guard DNS resolution through `socket.getaddrinfo`."""
        _check_dns("getaddrinfo", host)
        found = _originals["getaddrinfo"](host, *a, **k)
        _remember(host, [entry[4][0] for entry in found])
        return found

    def gethostbyname_guard(host: Any) -> Any:
        """Guard `socket.gethostbyname` lookups."""
        _check_dns("gethostbyname", host)
        found = _originals["gethostbyname"](host)
        _remember(host, [found])
        return found

    def gethostbyname_ex_guard(host: Any) -> Any:
        """Guard `socket.gethostbyname_ex` lookups."""
        _check_dns("gethostbyname_ex", host)
        found = _originals["gethostbyname_ex"](host)
        _remember(host, found[2])
        return found

    def wrap_socket_guard(self: Any, sock: Any, *a: Any, **k: Any) -> Any:
        """Reject TLS when the policy permits no peer to speak it with."""
        if allow_localhost or allowed:
            # The socket's own connect is what decides which peers are reachable.
            return _originals["wrap_socket"](self, sock, *a, **k)
        _trace("blocked ssl.SSLContext.wrap_socket reason=no-network")
        raise violation("network disabled: TLS", guard="network", target="TLS")

    def socketpair_guard(*a: Any, **k: Any) -> Any:
        """Permit socketpair, which only ever connects a process to itself."""
        # Every asyncio event loop needs one. On Windows it is emulated with a
        # loopback connection, which must not depend on allow_localhost.
        with trusted():
            return _originals["socketpair"](*a, **k)

    def fromfd_guard(*a: Any, **k: Any) -> Any:  # pylint: disable=unused-argument
        """Reject reconstruction of sockets from file descriptors."""
        # Reconstructing a socket from a leaked fd bypasses our class. Block.
        _trace("blocked socket.fromfd reason=no-network")
        raise violation("network disabled: fromfd", guard="network", target="fromfd")

    def fromshare_guard(*a: Any, **k: Any) -> Any:  # pylint: disable=unused-argument
        """Reject reconstruction of sockets from shared state."""
        _trace("blocked socket.fromshare reason=no-network")
        raise violation(
            "network disabled: fromshare", guard="network", target="fromshare"
        )

    socket.socket = GuardedSocket  # type: ignore[misc]
    if getattr(socket, "SocketType", None) is not None:
        socket.SocketType = GuardedSocket
    socket.create_connection = create_connection_guard
    socket.getaddrinfo = getaddrinfo_guard
    socket.gethostbyname = gethostbyname_guard
    socket.gethostbyname_ex = gethostbyname_ex_guard
    ssl.SSLContext.wrap_socket = wrap_socket_guard  # type: ignore[method-assign]
    if "socketpair" in _originals:
        socket.socketpair = socketpair_guard
    if "fromfd" in _originals:
        socket.fromfd = fromfd_guard
    if "fromshare" in _originals and hasattr(socket, "fromshare"):
        socket.fromshare = fromshare_guard

    # The Windows proactor loop connects through _overlapped, which neither
    # calls socket.connect nor raises an audit event.
    proactor: Any = getattr(
        getattr(asyncio, "windows_events", None), "IocpProactor", None
    )
    if proactor is not None:
        _originals["proactor.connect"] = proactor.connect
        _originals["proactor.sendto"] = proactor.sendto

        def proactor_connect(self: Any, conn: Any, address: Any) -> Any:
            """Guard connections made by the Windows proactor event loop."""
            _check("connect", address)
            return _originals["proactor.connect"](self, conn, address)

        def proactor_sendto(
            self: Any, conn: Any, buf: Any, flags: int = 0, addr: Any = None
        ) -> Any:
            """Guard datagrams sent by the Windows proactor event loop."""
            if addr is not None:
                _check("sendto", addr)
            return _originals["proactor.sendto"](self, conn, buf, flags, addr)

        proactor.connect = proactor_connect
        proactor.sendto = proactor_sendto

    def _on_sendmsg(args: tuple[Any, ...]) -> None:
        """Check the destination of an unconnected `sendmsg`."""
        if args[1] is not None:
            _check("sendmsg", args[1])

    def _on_reverse_dns(args: tuple[Any, ...]) -> None:
        """Check a reverse lookup; loopback never leaves the machine."""
        if not _is_loopback(_normalize_host(_host_from(args[0]))):
            _check_dns("gethostbyaddr", args[0])

    audit.register(
        "network",
        {
            "socket.connect": lambda args: _check("connect", args[1]),
            "socket.sendto": lambda args: _check("sendto", args[1]),
            "socket.sendmsg": _on_sendmsg,
            "socket.bind": lambda args: _check_bind(args[1]),
            "socket.getaddrinfo": lambda args: _check_dns("getaddrinfo", args[0]),
            "socket.gethostbyname": lambda args: _check_dns("gethostbyname", args[0]),
            "socket.gethostbyaddr": _on_reverse_dns,
            "socket.getnameinfo": _on_reverse_dns,
        },
    )


def uninstall() -> None:
    """Restore the original networking APIs."""
    global _installed
    if not _installed:
        return
    audit.unregister("network")
    socket.socket = _originals["socket_cls"]  # type: ignore[misc]
    if _originals.get("SocketType") is not None:
        socket.SocketType = _originals["SocketType"]
    socket.create_connection = _originals["create_connection"]
    socket.getaddrinfo = _originals["getaddrinfo"]
    socket.gethostbyname = _originals["gethostbyname"]
    socket.gethostbyname_ex = _originals["gethostbyname_ex"]
    ssl.SSLContext.wrap_socket = _originals["wrap_socket"]  # type: ignore
    if "socketpair" in _originals:
        socket.socketpair = _originals["socketpair"]
    if "fromfd" in _originals:
        socket.fromfd = _originals["fromfd"]
    if "fromshare" in _originals and hasattr(socket, "fromshare"):
        socket.fromshare = _originals["fromshare"]
    if "proactor.connect" in _originals:
        proactor: Any = getattr(asyncio, "windows_events").IocpProactor  # noqa: B009
        proactor.connect = _originals["proactor.connect"]
        proactor.sendto = _originals["proactor.sendto"]
    _originals.clear()
    _installed = False
