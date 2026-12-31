"""Context managers and decorators for process-wide guard activation."""

from __future__ import annotations

import functools
import inspect
import os
import threading
from collections.abc import Callable, Iterable
from contextlib import AbstractAsyncContextManager, ContextDecorator
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from .errors import PolicyViolation
from .guards import _remove_all, audit, filesystem, install_all, network, uninstall_all
from .guards._common import add_sink, remove_sink, trusted

if TYPE_CHECKING:
    from .profiles import GuardConfig

# Process-wide merged policy state for guard activation.
_LOCK = threading.RLock()
_ACTIVE_CONFIGS: list[BlockConfig] = []
# Sealed latch: once set, the active policy can only get stricter and
# guards.uninstall_all() does nothing. The latch is per-process and never
# resets. Code that reaches into these modules can still undo it, but not by
# calling a public function.
_SEALED = False


@dataclass
class BlockConfig:
    """Describe the guard policy contributed by one blocker instance."""

    block_network: bool = False
    block_subprocess: bool = False
    fs_readonly: bool = False
    # A tuple means that a path must be inside every one of the roots.
    fs_root: str | tuple[str, ...] | None = None
    block_environment: bool = False
    block_code_exec: bool = False
    block_interpreter_mutation: bool = False
    block_native: bool = False
    allow_localhost: bool = False
    allow_domains: list[str] = field(default_factory=list)
    deny_imports: list[str] = field(default_factory=list)
    trace: bool = False
    sealed: bool = False
    # Raise on exit if a violation was caught by the guarded code.
    strict: bool = False

    @classmethod
    def from_guard_config(cls, cfg: GuardConfig) -> BlockConfig:
        """Convert the CLI-style config into its programmatic equivalent."""
        return cls(
            block_network=cfg.no_network,
            block_subprocess=cfg.no_subprocess,
            fs_readonly=cfg.fs_readonly,
            fs_root=cfg.fs_root,
            block_environment=cfg.no_environment,
            block_code_exec=cfg.no_code_exec,
            block_interpreter_mutation=cfg.no_interpreter_mutation,
            block_native=cfg.block_native,
            allow_localhost=cfg.allow_localhost,
            allow_domains=list(cfg.allow_domains),
            deny_imports=list(cfg.deny_imports),
            trace=cfg.trace,
            sealed=cfg.sealed,
        )

    @classmethod
    def from_kwargs(cls, **kw: Any) -> BlockConfig:
        """Normalize accepted keyword aliases into a config instance."""
        # Accept both long and short kw names
        mapping = {
            "block_network": "block_network",
            "no_network": "block_network",
            "block_subprocess": "block_subprocess",
            "no_subprocess": "block_subprocess",
            "fs_readonly": "fs_readonly",
            "fs_root": "fs_root",
            "block_environment": "block_environment",
            "no_environment": "block_environment",
            "no_env": "block_environment",
            "block_code_exec": "block_code_exec",
            "no_code_exec": "block_code_exec",
            "block_interpreter_mutation": "block_interpreter_mutation",
            "no_interpreter_mutation": "block_interpreter_mutation",
            "block_native": "block_native",
            "allow_localhost": "allow_localhost",
            "allow_domains": "allow_domains",
            "deny_imports": "deny_imports",
            "trace": "trace",
            "sealed": "sealed",
            "strict": "strict",
        }
        data: dict[str, Any] = {}
        for k, v in kw.items():
            if k not in mapping:
                raise TypeError(f"Unknown argument: {k}")
            data[mapping[k]] = v
        return cls(**data)

    def __or__(self, other: BlockConfig) -> BlockConfig:
        """Compose two policies.  Alias for ``merged_with``."""
        return self.merged_with(other)

    def merged_with(self, other: BlockConfig) -> BlockConfig:
        """Compose two descriptions of one policy, such as a profile and extras.

        Every setting is unioned, including the allow-lists. Nested blockers
        are combined by ``tightened_by`` instead.
        """
        return BlockConfig(
            block_network=self.block_network or other.block_network,
            block_subprocess=self.block_subprocess or other.block_subprocess,
            fs_readonly=self.fs_readonly or other.fs_readonly,
            fs_root=other.fs_root or self.fs_root,
            block_environment=self.block_environment or other.block_environment,
            block_code_exec=self.block_code_exec or other.block_code_exec,
            block_interpreter_mutation=(
                self.block_interpreter_mutation or other.block_interpreter_mutation
            ),
            block_native=self.block_native or other.block_native,
            allow_localhost=self.allow_localhost or other.allow_localhost,
            allow_domains=list(dict.fromkeys(self.allow_domains + other.allow_domains)),
            deny_imports=list(dict.fromkeys(self.deny_imports + other.deny_imports)),
            trace=self.trace or other.trace,
            sealed=self.sealed or other.sealed,
            strict=self.strict or other.strict,
        )

    def tightened_by(self, inner: BlockConfig) -> BlockConfig:
        """Return the policy in force when ``inner`` is nested in this one.

        An action is permitted only if both policies permit it, so allow-lists
        are intersected. A policy that does not block the network has no say in
        what may be reached, and its allow-list is ignored.
        """
        merged = self.merged_with(inner)
        if self.block_network and inner.block_network:
            merged.allow_localhost = self.allow_localhost and inner.allow_localhost
            merged.allow_domains = network.intersect_domains(
                self.allow_domains, inner.allow_domains
            )
        else:
            source = self if self.block_network else inner
            merged.allow_localhost = source.allow_localhost
            merged.allow_domains = list(source.allow_domains)
        merged.fs_root = _narrowest(
            (*_roots(self), *_roots(inner)),
        )
        return merged


def _roots(cfg: BlockConfig) -> tuple[str, ...]:
    """Return the read roots that a config enforces."""
    if not cfg.fs_readonly or not cfg.fs_root:
        return ()
    return (cfg.fs_root,) if isinstance(cfg.fs_root, str) else tuple(cfg.fs_root)


def _narrowest(roots: tuple[str, ...]) -> str | tuple[str, ...] | None:
    """Drop roots that contain another root and so add no restriction."""
    # pylint: disable=protected-access
    kept: list[str] = []
    for root in dict.fromkeys(roots):
        if any(filesystem._is_within(other, root) for other in kept):
            continue
        kept = [other for other in kept if not filesystem._is_within(root, other)]
        kept.append(root)
    if len(kept) > 1:
        return tuple(kept)
    return kept[0] if kept else None


def _effective_config() -> BlockConfig:
    """Combine the active blockers so that none can loosen another."""
    cfg = BlockConfig()
    for item in _ACTIVE_CONFIGS:
        cfg = cfg.tightened_by(item)
    return cfg


def _install_for_config(cfg: BlockConfig) -> None:
    """Install the guard set described by a merged blocker config."""
    install_all(
        net=(
            {
                "allow_localhost": cfg.allow_localhost,
                "allow_domains": cfg.allow_domains,
                "trace": cfg.trace,
            }
            if cfg.block_network
            else None
        ),
        subproc=({"trace": cfg.trace} if cfg.block_subprocess else None),
        fs=({"fs_root": cfg.fs_root, "trace": cfg.trace} if cfg.fs_readonly else None),
        env=({"trace": cfg.trace} if cfg.block_environment else None),
        code=({"trace": cfg.trace} if cfg.block_code_exec else None),
        interp=({"trace": cfg.trace} if cfg.block_interpreter_mutation else None),
        imports=(
            {
                "block_native": cfg.block_native,
                "trace": cfg.trace,
                "block_subprocess_libs": cfg.block_subprocess,
                "block_pickle": cfg.block_code_exec,
                "deny_imports": cfg.deny_imports,
            }
            if cfg.block_native or cfg.deny_imports or cfg.block_code_exec
            else None
        ),
    )


def _reapply_guards_locked() -> None:
    """Reinstall guards to reflect the current active blocker stack."""
    # audit.transaction keeps the old policy enforced for other threads while
    # the monkeypatches are swapped; trusted() exempts the swap itself.
    with trusted(), audit.transaction():
        if _SEALED:
            if _ACTIVE_CONFIGS:
                # Collapse to one entry: nothing is ever removed once sealed.
                _ACTIVE_CONFIGS[:] = [_effective_config()]
                _remove_all()
                _install_for_config(_ACTIVE_CONFIGS[0])
            return
        uninstall_all()
        if _ACTIVE_CONFIGS:
            _install_for_config(_effective_config())


def _forget_locked(cfg: BlockConfig) -> None:
    """Drop one activation of a config, matched by identity."""
    for index in range(len(_ACTIVE_CONFIGS) - 1, -1, -1):
        if _ACTIVE_CONFIGS[index] is cfg:
            del _ACTIVE_CONFIGS[index]
            return


class _HermeticBlocker(
    ContextDecorator, AbstractAsyncContextManager["_HermeticBlocker"]
):
    """Manage a blocker policy as a sync or async context manager."""

    def __init__(self, cfg: BlockConfig) -> None:
        """Store the policy that should be applied on entry."""
        self.cfg = cfg
        # Actions blocked while this blocker was active, including any whose
        # exception was caught before it got here.
        self.violations: list[PolicyViolation] = []
        self._activations: list[BlockConfig] = []

    # ---- sync protocol ----
    def __enter__(self) -> _HermeticBlocker:
        """Activate this blocker policy for the current process."""
        global _SEALED
        with _LOCK:
            # A copy per activation, with the root fixed before any chdir.
            active = replace(self.cfg)
            if roots := _roots(self.cfg):
                active.fs_root = _narrowest(tuple(map(os.path.realpath, roots)))
            _ACTIVE_CONFIGS.append(active)
            try:
                _reapply_guards_locked()
            except BaseException:
                _forget_locked(active)
                _reapply_guards_locked()
                raise
            if self.cfg.sealed:
                _SEALED = True
            self._activations.append(active)
            add_sink(self.violations)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        """Remove this blocker policy and restore the merged state."""
        with _LOCK:
            if not self._activations:
                return
            active = self._activations.pop()
            remove_sink(self.violations)
            if not _SEALED:
                _forget_locked(active)
                _reapply_guards_locked()
        if self.cfg.strict and exc_type is None and self.violations:
            raise swallowed(self.violations)
        # don’t suppress exceptions

    # ---- async protocol ----
    async def __aenter__(self) -> _HermeticBlocker:
        """Activate the blocker policy inside an async context."""
        # Reuse sync enter; safe in async contexts
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        """Tear down the blocker policy after an async context exits."""
        return self.__exit__(exc_type, exc, tb)

    # ---- decorator protocol ----
    def __call__(self, func: Any) -> Any:
        """Guard every call of ``func`` for as long as its body runs.

        Calling a coroutine or generator function only creates an object. The
        guard has to cover the later execution, not that call. Each call gets
        its own blocker, so recursion and threads do not share state.
        """

        def fresh() -> _HermeticBlocker:
            return _HermeticBlocker(self.cfg)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def coroutine(*args: Any, **kwargs: Any) -> Any:
                with fresh():
                    return await func(*args, **kwargs)

            return coroutine

        if inspect.isasyncgenfunction(func):
            return _guard_async_generator(func, fresh)

        if inspect.isgeneratorfunction(func):

            @functools.wraps(func)
            def generator(*args: Any, **kwargs: Any) -> Any:
                with fresh():
                    return (yield from func(*args, **kwargs))

            return generator

        @functools.wraps(func)
        def call(*args: Any, **kwargs: Any) -> Any:
            with fresh():
                return func(*args, **kwargs)

        return call


def _guard_async_generator(
    func: Callable[..., Any], fresh: Callable[[], _HermeticBlocker]
) -> Any:
    """Wrap an async generator function, forwarding asend and athrow."""

    @functools.wraps(func)
    async def async_generator(*args: Any, **kwargs: Any) -> Any:
        with fresh():
            inner = func(*args, **kwargs)
            try:
                item = await inner.asend(None)
                while True:
                    try:
                        sent = yield item
                    except GeneratorExit:
                        raise
                    except BaseException as exc:
                        item = await inner.athrow(exc)
                    else:
                        item = await inner.asend(sent)
            except StopAsyncIteration:
                return
            finally:
                await inner.aclose()

    return async_generator


def swallowed(violations: list[PolicyViolation]) -> PolicyViolation:
    """Describe violations that the guarded code caught and carried on from."""
    unique = list(dict.fromkeys(str(v) for v in violations))
    return PolicyViolation(
        f"blocked action caught by the guarded code: {'; '.join(unique)}",
        guard=violations[0].guard,
        target=violations[0].target,
    )


def hermetic_blocker(
    _config: BlockConfig | None = None,
    *,
    block_network: bool = False,
    block_subprocess: bool = False,
    fs_readonly: bool = False,
    fs_root: str | None = None,
    block_environment: bool = False,
    block_code_exec: bool = False,
    block_interpreter_mutation: bool = False,
    block_native: bool = False,
    allow_localhost: bool = False,
    allow_domains: Iterable[str] = (),
    deny_imports: Iterable[str] = (),
    trace: bool = False,
    sealed: bool = False,
    strict: bool = False,
    profile: str | None = None,
) -> _HermeticBlocker:
    """Build a blocker that applies the requested hermetic guards.

    Can be called in three ways::

        # 1. Keyword arguments (original API)
        hermetic_blocker(block_network=True)

        # 2. Pre-built BlockConfig object
        hermetic_blocker(BlockConfig(block_network=True))

        # 3. Named profile
        hermetic_blocker(profile="net-hermetic")

    Blocked actions are listed in the blocker's ``violations``, even if the
    guarded code caught the exception. With ``strict=True`` leaving the block
    raises ``PolicyViolation`` when there were any.
    """
    if _config is not None:
        if not isinstance(_config, BlockConfig):
            raise TypeError(
                f"hermetic_blocker() positional argument must be a BlockConfig, got {type(_config).__name__}"
            )
        cfg = _config
    else:
        cfg = BlockConfig(
            block_network=block_network,
            block_subprocess=block_subprocess,
            fs_readonly=fs_readonly,
            fs_root=fs_root,
            block_environment=block_environment,
            block_code_exec=block_code_exec,
            block_interpreter_mutation=block_interpreter_mutation,
            block_native=block_native,
            allow_localhost=allow_localhost,
            allow_domains=list(allow_domains or ()),
            deny_imports=list(deny_imports or ()),
            trace=trace,
            sealed=sealed,
            strict=strict,
        )

    if profile is not None:
        from .profiles import PROFILES  # avoid circular at module level

        prof = PROFILES.get(profile)
        if prof is None:
            raise ValueError(f"Unknown hermetic profile: {profile!r}")
        cfg = cfg | BlockConfig.from_guard_config(prof)

    return _HermeticBlocker(cfg)


# Optional convenience decorator with arguments name parity
def with_hermetic(
    _config: BlockConfig | None = None, **kwargs: Any
) -> _HermeticBlocker:
    """Mirror `hermetic_blocker` under a decorator-friendly name."""
    return hermetic_blocker(_config, **kwargs)
