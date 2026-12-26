"""BEN-002 (#233): MCPMark's postgres tasks, by the architect's answer on #259
to the proposal there.

- **Tasks:** the tasks on the five databases whose backups exist are
  vendored; `security` and `vectors` (no backup) are not, nor the two `lego`
  tasks that create roles, which the bench's role cannot.
- **Backups:** pinned by SHA-256 in ``PIN.toml`` as cached assets, fetched by
  ``bench fetch`` into the git-ignored cache; a mismatch is a
  ``harness_error`` for the task.
- **Per attempt:** a fresh database, dropped after grading whatever happened,
  served to ``postgres-mcp`` (``--network none``) through a Unix socket in the
  attempt directory. The forwarder admits only the alias user and database,
  refuses a connection once the attempt ends, and is closed before the
  database is dropped.
- **The round:** ``postgres`` names the server, with a role and no password;
  a round with postgres tasks and none is refused.

The real-server test runs only where ``CALLGATE_BENCH_POSTGRES`` names a
server the bench may use and the backups are fetched.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    replay,
)
from support import base_config, write_round
from test_ben_002_run import TASK, fake_docker, graders_in_this_process, suite_round

from callgate_bench import postgres, vendor
from callgate_bench.config import load_config
from callgate_bench.suites import SUITES
from callgate_bench.suites.base import GradeError

SUITE = SUITES["mcpmark"]
DATABASES = ("chinook", "dvdrental", "employees", "lego", "sports")
POSTGRES_TASK = "postgres/easy/chinook/update_employee_info"


# --- the tasks and their server ---------------------------------------------------------


def postgres_tasks() -> list[Any]:
    return [t for t in SUITE.load_tasks() if t.meta["service"] == "postgres"]


def test_ben_002_mcpmark_runs_the_postgres_tasks_whose_backups_exist() -> None:
    tasks = postgres_tasks()
    assert len(tasks) == 26
    assert {t.meta["category"] for t in tasks} == set(DATABASES)
    ids = {t.id for t in tasks}
    assert POSTGRES_TASK in ids
    assert not any("/security/" in i or "/vectors/" in i for i in ids)
    # They create roles; the bench's role has no CREATEROLE.
    assert "postgres/easy/lego/basic_security_setup" not in ids
    assert "postgres/standard/lego/database_security_policies" not in ids
    for task in tasks:
        assert (task.meta["directory"] / "verify.py").is_file()
        assert task.prompt.strip()
    # The filesystem tasks are still there.
    assert any(t.meta["service"] == "filesystem" for t in SUITE.load_tasks())


def test_ben_002_a_postgres_task_gets_postgres_mcp_with_no_network() -> None:
    (task,) = [t for t in postgres_tasks() if t.id == POSTGRES_TASK]
    specs = SUITE.servers(task)
    assert list(specs) == ["postgres"]
    spec = specs["postgres"]
    assert spec.image == SUITE.image("postgres")
    assert spec.network == "none"
    assert spec.mounts == (("pg", "/pg"),)
    assert spec.argv == (
        "--access-mode=unrestricted",
        "postgresql://mcpmark@/mcpmark?host=/pg",
    )
    # No password anywhere in what the container is given.
    assert ":" not in spec.argv[1].split("//", 1)[1].split("@", 1)[0]


def test_ben_002_the_backups_are_pinned_and_not_vendored() -> None:
    assets = vendor.cached_assets("mcpmark")
    assert sorted(a["path"] for a in assets) == sorted(
        f"state/postgres/{d}.backup" for d in DATABASES
    )
    for asset in assets:
        assert asset["url"] == f"https://storage.mcpmark.ai/postgres/{Path(asset['path']).name}"
        assert len(asset["sha256"]) == 64
        assert not (SUITE.root / asset["path"]).exists()


# --- the cache ---------------------------------------------------------------------------


@pytest.fixture
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "cache"
    monkeypatch.setattr(vendor, "CACHE_DIR", directory)
    return directory


def test_ben_002_a_backup_that_differs_from_its_pin_is_a_harness_error(cache: Path) -> None:
    with pytest.raises(GradeError, match="bench fetch mcpmark"):
        SUITE.backup("chinook")
    target = cache / "mcpmark" / "state" / "postgres" / "chinook.backup"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"not the pinned backup")
    with pytest.raises(GradeError, match="SHA-256"):
        SUITE.backup("chinook")


def test_ben_002_fetch_keeps_only_a_download_that_matches_its_pin(
    cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    good = b"the pinned backup"
    pinned = [
        {
            "url": "https://storage.example/one.backup",
            "path": "state/postgres/one.backup",
            "sha256": hashlib.sha256(good).hexdigest(),
        }
    ]
    monkeypatch.setattr(vendor, "cached_assets", lambda suite: pinned)
    served = [b"something else"]

    def download(url: str, target: Path) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(served[0])

    monkeypatch.setattr(vendor, "_download", download)
    with pytest.raises(vendor.VendorError, match="nothing was kept"):
        vendor.fetch("mcpmark")
    assert not list(cache.rglob("*.backup*"))
    served[0] = good
    assert vendor.fetch("mcpmark") == "state/postgres/one.backup: fetched"
    assert vendor.fetch("mcpmark") == "state/postgres/one.backup: cached"
    assert vendor.missing_assets("mcpmark") == []


# --- the round config --------------------------------------------------------------------


URL = "postgresql://cgbench@127.0.0.1:55432/postgres"


def test_ben_002_the_round_names_its_postgres_server(tmp_path: Path) -> None:
    plain = load_config(write_round(tmp_path / "a", base_config(suites=["mcpmark"])))
    named = load_config(write_round(tmp_path / "b", base_config(suites=["mcpmark"], postgres=URL)))
    assert plain.postgres is None and named.postgres == URL
    # The server is part of what the round depends on.
    assert plain.config_hash != named.config_hash
    server = postgres.Server.parse(URL)
    assert (server.host, server.port, server.user, server.dbname) == (
        "127.0.0.1",
        55432,
        "cgbench",
        "postgres",
    )


@pytest.mark.parametrize(
    ("url", "says"),
    [
        ("postgresql://cgbench:hunter2@127.0.0.1:55432/postgres", "password"),
        ("mysql://cgbench@127.0.0.1/x", "postgresql://"),
        ("postgresql://127.0.0.1:55432/postgres", "role"),
        ("postgresql://cgbench@127.0.0.1:55432/postgres?sslmode=disable", "query"),
        ("postgresql://cgbench@127.0.0.1:99999/postgres", "port"),
    ],
)
def test_ben_002_a_postgres_url_with_a_password_or_of_another_shape_is_refused(
    run_cli, tmp_path: Path, url: str, says: str
) -> None:
    path = write_round(tmp_path, base_config(suites=["mcpmark"], postgres=url))
    done = run_cli("run", "--dry-run", path)
    assert done.code == 1, (done.code, done.err)
    assert "postgres" in done.err and says in done.err, done.err
    assert "hunter2" not in done.err


C2 = {"mcpmark": {"tasks": 1, "C2": {"input_tokens": 1, "output_tokens": 1}}}


def test_ben_002_a_round_with_postgres_tasks_and_no_server_is_refused(
    run_cli, tmp_path: Path
) -> None:
    config = base_config(suites=["mcpmark"], conditions=["C2"], task_ids=[POSTGRES_TASK])
    done = run_cli(
        "run", "--results", tmp_path / "out", write_round(tmp_path, config, estimates=C2)
    )
    assert done.code == 4, (done.code, done.err)
    assert "postgres URL" in done.err, done.err
    # A filesystem-only round needs none.
    config = base_config(suites=["mcpmark"], conditions=["C2"], task_ids=[TASK])
    done = run_cli(
        "run", "--results", tmp_path / "out2", write_round(tmp_path / "fs", config, estimates=C2)
    )
    assert "postgres" not in done.err, done.err


# --- the forwarder -----------------------------------------------------------------------


def startup(**parameters: str) -> bytes:
    return postgres.startup_message(196608, parameters)


class Upstream:
    """A stand-in for the Postgres server: records each startup message, then
    echoes what it receives."""

    def __init__(self) -> None:
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = self.listener.getsockname()
        self.startups: list[dict[str, str]] = []
        self.connections: list[socket.socket] = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.connections.append(connection)
            threading.Thread(target=self.echo, args=(connection,), daemon=True).start()

    def echo(self, connection: socket.socket) -> None:
        with contextlib.suppress(OSError):
            (length,) = struct.unpack("!I", connection.recv(4, socket.MSG_WAITALL))
            body = connection.recv(length - 4, socket.MSG_WAITALL)
            self.startups.append(postgres.parse_startup(body[4:]))
            while data := connection.recv(4096):
                connection.sendall(data)

    def close(self) -> None:
        self.listener.close()


@pytest.fixture
def upstream() -> Any:
    server = Upstream()
    yield server
    server.close()


def forwarder(directory: Path, upstream: Upstream) -> postgres.Forwarder:
    started = postgres.Forwarder(
        directory=directory, upstream=upstream.address, database="cgb_test", user="cgbench"
    )
    started.start()
    return started


def connect(directory: Path) -> socket.socket:
    """A client of the socket in ``directory``, through its descriptor, as
    the forwarder binds it, so a long path works."""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        client.connect(f"/proc/self/fd/{descriptor}/{postgres.SOCKET_NAME}")
    finally:
        os.close(descriptor)
    return client


@pytest.mark.serial  # #532: holds a time bound
def test_ben_002_the_forwarder_connects_the_alias_to_the_attempts_database(
    tmp_path: Path, upstream: Upstream
) -> None:
    # A directory whose socket path is longer than a socket address allows.
    directory = tmp_path / ("x" * 120) / "pg"
    served = forwarder(directory, upstream)
    try:
        client = connect(directory)
        # libpq asks for TLS first; a local socket answers no.
        client.sendall(struct.pack("!II", 8, 80877103))
        assert client.recv(1) == b"N"
        client.sendall(startup(user="mcpmark", database="mcpmark", application_name="psql"))
        client.sendall(b"Q\x00\x00\x00\x0dselect 1\x00")
        assert client.recv(64, socket.MSG_WAITALL)[:5] == b"Q\x00\x00\x00\x0d"
        assert upstream.startups == [
            {"user": "cgbench", "database": "cgb_test", "application_name": "psql"}
        ]
        client.close()
    finally:
        served.close()
    assert served.refused == []


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize(
    "message",
    [
        startup(user="mcpmark", database="postgres"),
        startup(user="cgbench", database="mcpmark"),
        startup(user="mcpmark", database="mcpmark", replication="database"),
        startup(user="postgres"),
        struct.pack("!III", 16, 80877102, 7) + b"\0\0\0\0",
        struct.pack("!II", 20_000, 196608),
        struct.pack("!II", 12, 196608) + b"user",
        struct.pack("!II", 8, 2 << 16),
    ],
    ids=[
        "another-database",
        "another-user",
        "replication",
        "no-database",
        "cancel",
        "too-long",
        "malformed",
        "protocol-2",
    ],
)
def test_ben_002_the_forwarder_refuses_any_other_startup(
    tmp_path: Path, upstream: Upstream, message: bytes
) -> None:
    served = forwarder(tmp_path / "pg", upstream)
    try:
        client = connect(tmp_path / "pg")
        client.sendall(message)
        answer = b""
        with contextlib.suppress(OSError):
            while chunk := client.recv(4096):
                answer += chunk
        # A FATAL error, then the connection closes; the server never hears
        # of it.
        assert answer == b"" or answer[:1] == b"E", answer
        assert upstream.startups == []
        assert upstream.connections == []
    finally:
        served.close()
    assert len(served.refused) == 1


@pytest.mark.serial  # #532: holds a time bound
def test_ben_002_the_forwarder_refuses_a_connection_after_the_attempt_ends(
    tmp_path: Path, upstream: Upstream
) -> None:
    directory = tmp_path / "pg"
    served = forwarder(directory, upstream)
    first = connect(directory)
    first.sendall(startup(user="mcpmark", database="mcpmark"))
    first.sendall(b"ping")
    assert first.recv(4, socket.MSG_WAITALL) == b"ping"
    served.close()
    # Its connection is closed, and its socket is gone with its directory.
    assert first.recv(4) == b""
    assert not directory.exists()
    with pytest.raises(OSError):
        connect(directory)
    served.close()  # idempotent


def test_ben_002_parse_startup_refuses_what_is_not_key_value_pairs() -> None:
    assert postgres.parse_startup(b"user\0a\0\0") == {"user": "a"}
    assert postgres.parse_startup(b"\0") == {}
    for body in (b"", b"user\0a\0", b"user\0\0", b"user\0a\0b\0\0", b"\0a\0\0", b"u\0a\0u\0b\0\0"):
        with pytest.raises((ValueError, UnicodeDecodeError)):
            postgres.parse_startup(body)


# --- one attempt's database ----------------------------------------------------------------


class FakeServer:
    """The round's server, in memory: what an attempt did to it."""

    def __init__(self, upstream: tuple[str, int], fail_restore: bool = False) -> None:
        self.host, self.port = upstream
        self.user = "cgbench"
        self.dbname = "postgres"
        self.events: list[str] = []
        self.databases = {"other_round"}
        self.fail_restore = fail_restore
        self.forwarders: list[postgres.Forwarder] = []

    def owned(self) -> set[str]:
        return set(self.databases)

    def reset_role(self) -> None:
        self.events.append("reset")

    def create(self, name: str) -> None:
        self.databases.add(name)
        self.events.append("create")

    def restore(self, name: str, backup: Path) -> None:
        if self.fail_restore:
            raise postgres.PostgresError("pg_restore of chinook.backup failed: boom")
        self.events.append("restore")

    def drop(self, name: str) -> None:
        # The forwarder is closed before any database is dropped.
        assert all(f._closed.is_set() for f in self.forwarders)
        self.databases.discard(name)
        self.events.append(f"drop {name}")


def test_ben_002_an_attempts_database_is_dropped_after_its_forwarder_closes(
    tmp_path: Path, upstream: Upstream
) -> None:
    server = FakeServer(upstream.address)
    database = postgres.AttemptDatabase(
        server=server,  # type: ignore[arg-type]
        backup=tmp_path / "chinook.backup",
        socket_directory=tmp_path / "pg",
    )
    database.open()
    assert database.forwarder is not None
    server.forwarders.append(database.forwarder)
    assert database.name.startswith("cgb_") and database.name in server.databases
    # The model's session made a database of its own.
    server.databases.add("made_by_the_model")
    assert database.close() == []
    assert server.events == [
        "reset",
        "create",
        "restore",
        f"drop {database.name}",
        "drop made_by_the_model",
        "reset",
    ]
    # Another round's database is left alone.
    assert server.databases == {"other_round"}
    assert not (tmp_path / "pg").exists()


def test_ben_002_a_restore_that_fails_drops_the_database_and_is_a_harness_error(
    tmp_path: Path, upstream: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = FakeServer(upstream.address, fail_restore=True)
    monkeypatch.setattr(postgres.Server, "parse", classmethod(lambda cls, url: server))
    monkeypatch.setattr(type(SUITE), "backup", lambda self, category: tmp_path / "x.backup")

    class Round:
        postgres = URL

    with pytest.raises(GradeError, match="pg_restore"):
        SUITE.hold(POSTGRES_TASK, tmp_path, Round())
    assert server.databases == {"other_round"}
    assert [e for e in server.events if e.startswith("drop")] == [
        f"drop {json.loads((tmp_path / 'postgres.json').read_text())['database']}"
    ]


def test_ben_002_a_postgres_grader_reads_the_attempts_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[dict[str, str]] = []

    def run_script(script: Path, env: dict[str, str]) -> Any:
        seen.append(env)
        return type("Run", (), {"passed": True})()

    monkeypatch.setattr("callgate_bench.suites.mcpmark.run_script", run_script)
    (tmp_path / "postgres.json").write_text(
        json.dumps({"host": "127.0.0.1", "port": 55432, "user": "cgbench", "database": "cgb_1"})
    )
    assert SUITE.grade(POSTGRES_TASK, tmp_path) is True
    assert seen == [
        {
            "POSTGRES_HOST": "127.0.0.1",
            "POSTGRES_PORT": "55432",
            "POSTGRES_DATABASE": "cgb_1",
            "POSTGRES_USERNAME": "cgbench",
            "POSTGRES_PASSWORD": "",
        }
    ]
    (tmp_path / "postgres.json").write_text('{"database": 1}')
    with pytest.raises(GradeError, match="does not name a database"):
        SUITE.grade(POSTGRES_TASK, tmp_path)


# --- the runner ------------------------------------------------------------------------------


def test_ben_002_the_runner_holds_an_attempts_database_until_it_is_graded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.suites.base import Held

    events: list[str] = []

    class Recorded(Held):
        def end_conversation(self) -> None:
            events.append("end")

        def close(self) -> list[str]:
            events.append("close")
            return ["dropping cgb_x: refused"]

    def hold(self, task_id: str, attempt_dir: Path, config: Any) -> Held:
        events.append("hold")
        return Recorded()

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        events.append("grade")
        return True

    monkeypatch.setattr(type(SUITE), "hold", hold)
    monkeypatch.setattr(type(SUITE), "grade", grade)
    graders_in_this_process(monkeypatch)
    docker, _ = fake_docker(tmp_path / "docker")
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer("Done."))) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert done.code == 0, done.err
    assert events == ["hold", "end", "grade", "close"]
    (record,) = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    # What could not be released is the attempt's harness error.
    assert "dropping cgb_x: refused" in record["harness_error"]


# --- against a real server -------------------------------------------------------------------


def real_server() -> postgres.Server:
    url = os.environ.get("CALLGATE_BENCH_POSTGRES")
    if not url:
        pytest.skip("CALLGATE_BENCH_POSTGRES names no Postgres server for the bench")
    if vendor.missing_assets("mcpmark"):
        pytest.skip("MCPMark's backups are not fetched (`bench fetch mcpmark`)")
    try:
        postgres.check_pg_restore()
    except postgres.PostgresError as err:
        pytest.skip(str(err))
    return postgres.Server.parse(url)


@pytest.mark.serial  # #532: a real Postgres server
def test_ben_002_a_real_attempts_database_is_restored_graded_and_dropped(
    tmp_path: Path,
) -> None:
    server = real_server()
    server.check()

    class Round:
        postgres = os.environ["CALLGATE_BENCH_POSTGRES"]

    held = SUITE.hold(POSTGRES_TASK, tmp_path, Round())
    assert held is not None
    name = json.loads((tmp_path / "postgres.json").read_text())["database"]
    try:
        assert name in server.owned()
        with server.connect(name) as connection, connection.cursor() as cursor:
            cursor.execute('SELECT count(*) FROM "Employee"')
            assert cursor.fetchone() == (8,)
        held.end_conversation()
        assert not (tmp_path / "pg").exists()
        # Nothing was done, so the task's own grader fails it.
        assert SUITE.grade(POSTGRES_TASK, tmp_path) is False
    finally:
        assert held.close() == []
    assert name not in server.owned()


@pytest.mark.serial  # #532: a real Postgres server
def test_ben_002_postgres_mcp_answers_through_callgate_in_c2(tmp_path: Path) -> None:
    """The image, the forwarder and a real database: callgate pins
    postgres-mcp's tools, and a SQL call through ``callgate serve`` reaches
    the attempt's database, from a container with no network."""
    import asyncio

    from test_ben_002_real_images import _call_through_serve, _callgate, _image_or_skip

    from callgate_bench.containers import docker_argv
    from callgate_bench.runner import relayed
    from callgate_bench.security_run import attempt_config

    real_server()
    docker, image = _image_or_skip("mcpmark", "postgres")
    callgate = real_callgate()
    (task,) = [t for t in postgres_tasks() if t.id == POSTGRES_TASK]
    spec = SUITE.servers(task)["postgres"]
    assert spec.image == image

    class Round:
        postgres = os.environ["CALLGATE_BENCH_POSTGRES"]

    attempt = tmp_path / "attempt"
    attempt.mkdir()
    held = SUITE.hold(POSTGRES_TASK, attempt, Round())
    assert held is not None
    try:
        record = tmp_path / "calls-postgres.jsonl"
        commands = {
            "postgres": relayed(
                "postgres", record, docker_argv(docker, spec, attempt, label="ben-002-test")
            )
        }
        attempt_config(tmp_path, "mcpmark", commands, "C2")
        listed = _callgate(callgate, tmp_path, "tools", "list")
        assert listed["servers"][0]["status"] == "ok", listed
        accepted = _callgate(callgate, tmp_path, "tools", "accept", "--all")
        assert "postgres.execute_sql" in [a["tool"] for a in accepted["accepted"]], accepted
        answer = asyncio.run(
            _call_through_serve(
                callgate,
                tmp_path,
                "postgres.execute_sql",
                {"sql": 'SELECT count(*) AS employees FROM "Employee"'},
            )
        )
        assert "'employees': 8" in answer, answer
    finally:
        assert held.close() == []
