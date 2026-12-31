"""Pytest plugin: run test bodies under hermetic guards.

Inactive unless a test has the ``hermetic`` marker or the project sets one of
the ``hermetic_*`` ini options.
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

import pytest

from hermetic.blocker import hermetic_blocker
from hermetic.errors import PolicyViolation

_VIOLATIONS = pytest.StashKey[list[PolicyViolation]]()

_BLOCK_NAMES = {
    "network": "block_network",
    "subprocess": "block_subprocess",
    "filesystem": "fs_readonly",
    "environment": "block_environment",
    "code_exec": "block_code_exec",
    "interpreter": "block_interpreter_mutation",
    "native": "block_native",
}


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register the ini options that guard a whole test suite."""
    parser.addini(
        "hermetic_block",
        f"guards for every test: {', '.join(_BLOCK_NAMES)}",
        type="args",
        default=[],
    )
    parser.addini(
        "hermetic_profile", "named hermetic profile for every test", default=""
    )
    parser.addini(
        "hermetic_allow_localhost",
        "permit loopback connections when the network is blocked",
        type="bool",
        default=False,
    )
    parser.addini(
        "hermetic_allow_domains",
        "domains reachable when the network is blocked",
        type="args",
        default=[],
    )
    parser.addini(
        "hermetic_deny_imports", "modules no test may import", type="args", default=[]
    )
    parser.addini(
        "hermetic_strict",
        "fail tests whose code catches a violation and carries on",
        type="bool",
        default=True,
    )


def _ini_settings(config: pytest.Config) -> dict[str, Any]:
    """Translate the ini options into hermetic_blocker arguments."""
    settings: dict[str, Any] = {}
    for name in config.getini("hermetic_block"):
        if name not in _BLOCK_NAMES:
            raise pytest.UsageError(
                f"hermetic_block: unknown guard {name!r}; "
                f"choose from {', '.join(_BLOCK_NAMES)}"
            )
        settings[_BLOCK_NAMES[name]] = True
    if config.getini("hermetic_profile"):
        settings["profile"] = config.getini("hermetic_profile")
    if config.getini("hermetic_deny_imports"):
        settings["deny_imports"] = config.getini("hermetic_deny_imports")
    if not settings:
        return {}
    settings["allow_localhost"] = config.getini("hermetic_allow_localhost")
    settings["allow_domains"] = config.getini("hermetic_allow_domains")
    return settings


def pytest_configure(config: pytest.Config) -> None:
    """Document the markers and reject bad settings before any test runs."""
    config.addinivalue_line(
        "markers",
        "hermetic(**kwargs): run the test body in hermetic_blocker(**kwargs), "
        "on top of the project's hermetic_* settings",
    )
    config.addinivalue_line(
        "markers", "no_hermetic: ignore the project's hermetic_* settings"
    )
    try:
        hermetic_blocker(**_ini_settings(config))
    except ValueError as e:
        raise pytest.UsageError(str(e)) from e


def _settings(item: pytest.Item) -> dict[str, Any]:
    """Combine project settings with the item's markers; the closest wins."""
    settings = (
        {} if item.get_closest_marker("no_hermetic") else _ini_settings(item.config)
    )
    markers = list(item.iter_markers("hermetic"))
    for marker in reversed(markers):
        if marker.args:
            raise pytest.UsageError("the hermetic marker takes keyword arguments only")
        settings.update(marker.kwargs)
    if settings:
        settings.setdefault("strict", item.config.getini("hermetic_strict"))
    return settings


@pytest.fixture
def hermetic_violations(request: pytest.FixtureRequest) -> list[PolicyViolation]:
    """List the actions blocked so far in this test.

    Clear it when a violation was expected, so strict mode does not fail the test.
    """
    item: pytest.Item = request.node
    return item.stash.setdefault(_VIOLATIONS, [])


@pytest.hookimpl(wrapper=True, trylast=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, object, object]:
    """Guard the test body, but not fixture setup or teardown."""
    settings = _settings(item)
    if not settings:
        return (yield)
    blocker = hermetic_blocker(**settings)
    blocker.violations = item.stash.setdefault(_VIOLATIONS, [])
    with blocker:
        return (yield)
