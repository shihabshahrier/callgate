"""Fixtures for the BEN-001 tests.

Every test runs with a fresh ``HOME``, no API keys or tokens in the
environment, and a working directory that is not the config's directory. So
every test also checks that the harness needs no keys for what it does, and
that relative paths in a config resolve against the config file.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any, ClassVar

# The MCP client's `stdio_client(server, errlog=sys.stderr)` binds its default
# when its module is first imported. Imported here, as the session starts,
# it binds the stream pytest's own capture gives `sys.stderr` (which has a
# file descriptor), never a test's `capsys` stream: an in-process run
# (`run_cli`) that imported it first under `capsys` left every later spawn
# with the default failing with `io.UnsupportedOperation: fileno` (batch
# 1224c, red on #480).
import mcp.client.stdio  # noqa: F401
import pytest
from harness_shard import VARIABLE, parse_shard, shard_of
from support import CliResult

# --- shards on CI (#534) -------------------------------------------------------
#
# With CALLGATE_BENCH_SHARD=<i>/<n> a run keeps the collected tests that fall
# to shard i of n (harness_shard.py) and deselects the rest; without it every
# collected test runs. A wrong value stops the run before collection.


_shard_key = pytest.StashKey[tuple[int, int]]()


def pytest_configure(config: pytest.Config) -> None:
    value = os.environ.get(VARIABLE)
    if value is not None:
        try:
            config.stash[_shard_key] = parse_shard(value)
        except ValueError as error:
            raise pytest.UsageError(str(error)) from None


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    shard = config.stash.get(_shard_key, None)
    if shard is None:
        return
    mine, count = shard
    kept = [item for item in items if shard_of(item.nodeid, count) == mine]
    if len(kept) < len(items):
        kept_ids = {id(item) for item in kept}
        config.hook.pytest_deselected(items=[item for item in items if id(item) not in kept_ids])
        items[:] = kept


# --- network guard ------------------------------------------------------------
#
# A process-wide audit hook (PEP 578) that, while active, records and blocks
# socket connects, DNS lookups, datagram sends and binds, and process starts.
# Process starts are blocked too because the guard cannot see a child's sockets.
# Audit hooks cannot be removed, so the hook is installed once and switched on
# and off by the ``network_guard`` fixture.

NETWORK_EVENTS = frozenset(
    {
        "socket.bind",
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyaddr",
        "socket.gethostbyname",
        "socket.getnameinfo",
        "socket.sendmsg",
        "socket.sendto",
    }
)
PROCESS_EVENTS = frozenset(
    {
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.spawn",
        "os.system",
        "subprocess.Popen",
    }
)


class NetworkBlocked(RuntimeError):
    """Raised inside the code under test when the guard blocks an operation."""


class _GuardState:
    active: ClassVar[bool] = False
    events: ClassVar[list[tuple[str, str]]] = []


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    if not _GuardState.active:
        return
    if event in NETWORK_EVENTS or event in PROCESS_EVENTS:
        _GuardState.events.append((event, repr(args)[:200]))
        raise NetworkBlocked(f"blocked by the BEN-001 test network guard: {event}")


sys.addaudithook(_audit_hook)


@pytest.fixture
def network_guard() -> Any:
    """Block network access and process starts; yield the list of attempts."""
    _GuardState.events = []
    _GuardState.active = True
    try:
        yield _GuardState.events
    finally:
        _GuardState.active = False


# --- isolated environment ------------------------------------------------------

_SECRET_ENV = re.compile(r"API_KEY|TOKEN|SECRET|PASSWORD", re.IGNORECASE)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch):
    """Fresh HOME, no secrets in the environment, cwd away from the config."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    # A test's docker is a stand-in of its own, so its attempts' locks are too.
    monkeypatch.setenv("CALLGATE_BENCH_LOCKS", str(home / "locks"))
    for name in list(os.environ):
        if _SECRET_ENV.search(name):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))
    return home


# --- running the CLI in process -------------------------------------------------


@pytest.fixture
def run_cli(capsys: pytest.CaptureFixture[str]):
    """Call ``callgate_bench.cli.main(argv)`` and capture exit code, stdout, stderr."""

    def run(*args: object) -> CliResult:
        from callgate_bench.cli import main

        capsys.readouterr()
        try:
            code = main([str(a) for a in args])
        except SystemExit as exc:
            code = exc.code
        out, err = capsys.readouterr()
        if code is None:
            code = 0
        elif not isinstance(code, int):
            code = 1
        return CliResult(code, out, err)

    return run


@pytest.fixture
def no_listing_before(monkeypatch: pytest.MonkeyPatch) -> None:
    """The round's own listing of its servers (#511, criterion 2) left out:
    for a test of one attempt that counts the commands it starts, breaks
    something the listing would meet first, or reads every key docker was
    given. Every other test of a security round runs it."""
    from callgate_bench.runner import Runner

    async def nothing(self: object, plan: object) -> None:
        return None

    monkeypatch.setattr(Runner, "listing_before", nothing)
