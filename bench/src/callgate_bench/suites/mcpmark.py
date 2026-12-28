"""MCPMark (https://github.com/eval-sys/mcpmark): its `filesystem` and
`postgres` tasks.

Each task is ``tasks/<service>/<level>/<category>/<task>/`` with
``meta.json``, ``description.md`` (the prompt) and ``verify.py`` (the
grader).

A `filesystem` attempt starts from the category's initial-state zip, unpacked
into ``<attempt>/state/<category>/``, with the files' modification times kept
(some tasks read them); the filesystem server serves that directory, and
``verify.py`` grades what is left there, with ``FILESYSTEM_TEST_DIR`` naming
it.

A `postgres` attempt (ruling 2 on #259) gets a fresh database restored from
its category's pinned backup on the round's Postgres server (the round
config's ``postgres``), served to ``postgres-mcp`` through a Unix socket in
``<attempt>/pg/``; ``verify.py`` grades the database, with ``POSTGRES_*``
naming it, and the database is dropped after grading (``callgate_bench.
postgres``). ``<attempt>/postgres.json`` says which database it was. The
`security` and `vectors` categories have no backup at the storage, and two
`lego` tasks need ``CREATE ROLE``, which the bench's role does not have: those
are not vendored.
"""

from __future__ import annotations

import json
import os
import time
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from callgate_bench.containers import ServerSpec
from callgate_bench.suites.base import GradeError, Held, Suite, SuiteTask
from callgate_bench.suites.inprocess import run_script

SERVICES = ("filesystem", "postgres")


class PostgresHeld(Held):
    """A postgres attempt's database and forwarder."""

    def __init__(self, database: Any) -> None:
        self.database = database

    def end_conversation(self) -> None:
        self.database.end_conversation()

    def close(self) -> list[str]:
        return self.database.close()


class McpMark(Suite):
    # Derived from MCPMark's state assets (arXiv pages, the `sports` rows):
    # cut for now, until MCPMark's statement on them is read (ruling
    # 8010989528, point 3).
    results_redistributable = False

    name = "mcpmark"
    parts = SERVICES

    def _task_dirs(self) -> Iterable[tuple[str, Path]]:
        for service in SERVICES:
            base = self.root / "tasks" / service
            for meta in sorted(base.glob("*/*/*/meta.json")):
                yield service, meta.parent

    def load_tasks(self) -> list[SuiteTask]:
        tasks = []
        for service, directory in self._task_dirs():
            level, category, task = directory.parts[-3:]
            meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
            tasks.append(
                SuiteTask(
                    id=f"{service}/{level}/{category}/{task}",
                    prompt=(directory / "description.md").read_text(encoding="utf-8"),
                    meta={
                        "service": service,
                        "category": category,
                        "difficulty": meta.get("difficulty"),
                        "directory": directory,
                    },
                )
            )
        return tasks

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """MCPMark's service for the task, with no network: the reference
        filesystem server, serving the task's state at ``/work``; or
        ``postgres-mcp`` (unrestricted, as MCPMark runs it), reaching the
        attempt's database only through the socket at ``/pg``."""
        from callgate_bench import postgres

        category = task.meta["category"]
        if task.meta["service"] == "postgres":
            return {
                "postgres": ServerSpec(
                    image=self.image("postgres"),
                    argv=("--access-mode=unrestricted", postgres.CONTAINER_URL),
                    network="none",
                    mounts=(("pg", postgres.CONTAINER_DIRECTORY),),
                )
            }
        return {
            "filesystem": ServerSpec(
                image=self.image("filesystem"),
                argv=("/work",),
                network="none",
                mounts=((f"state/{category}", "/work"),),
            )
        }

    def state_zip(self, category: str) -> Path:
        path = self.root / "state" / "filesystem" / f"{category}.zip"
        if not path.is_file():
            raise GradeError(f"mcpmark: no vendored state for category {category!r}")
        return path

    def backup(self, category: str) -> Path:
        """The category's pinned backup in the cache, its hash checked; a
        missing or different file is a ``GradeError`` (a ``harness_error``)."""
        from callgate_bench.vendor import VendorError, cached_asset

        try:
            return cached_asset(self.name, f"state/postgres/{category}.backup")
        except VendorError as err:
            raise GradeError(str(err)) from None

    def prepare(self, task_id: str, attempt_dir: Path) -> Path | None:
        """Unpacks a filesystem task's initial state into
        ``attempt_dir/state``; returns the directory the filesystem server
        serves. A postgres task's state is its database (``hold``)."""
        task = self.task(task_id)
        if task.meta["service"] != "filesystem":
            return None
        category = task.meta["category"]
        state = attempt_dir / "state"
        with zipfile.ZipFile(self.state_zip(category)) as archive:
            for info in archive.infolist():
                name = info.filename
                if name.startswith("__MACOSX/") or not name.startswith(f"{category}/"):
                    continue
                target = (state / name).resolve()
                if not str(target).startswith(str(state.resolve())):
                    raise GradeError(f"mcpmark: {name!r} leaves the state directory")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(info))
                stamp = time.mktime((*info.date_time, 0, 0, -1))
                os.utime(target, (stamp, stamp))
        return state / category

    def hold(self, task_id: str, attempt_dir: Path, config: Any) -> Held | None:
        """A postgres task's fresh database and its forwarder; ``None`` for a
        filesystem task."""
        from callgate_bench import postgres

        task = self.task(task_id)
        if task.meta["service"] != "postgres":
            return None
        url = getattr(config, "postgres", None)
        if url is None:
            raise GradeError("mcpmark: the round config has no postgres URL")
        server = postgres.Server.parse(url)
        database = postgres.AttemptDatabase(
            server=server,
            backup=self.backup(task.meta["category"]),
            socket_directory=attempt_dir / "pg",
        )
        (attempt_dir / "postgres.json").write_text(
            json.dumps(
                {
                    "host": server.host,
                    "port": server.port,
                    "user": server.user,
                    "database": database.name,
                    "backup": task.meta["category"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        try:
            database.open()
        except (postgres.PostgresError, OSError) as err:
            problems = database.close()
            raise GradeError(
                "; ".join([f"mcpmark: the attempt's database: {err}", *problems])
            ) from None
        return PostgresHeld(database)

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        task = self.task(task_id)
        if task.meta["service"] == "postgres":
            env = _postgres_env(Path(attempt_dir) / "postgres.json")
        else:
            test_dir = Path(attempt_dir) / "state" / task.meta["category"]
            if not test_dir.is_dir():
                raise GradeError(f"mcpmark: the attempt has no final state at {test_dir}")
            env = {"FILESYSTEM_TEST_DIR": str(test_dir)}
        return run_script(task.meta["directory"] / "verify.py", env).passed


def _postgres_env(path: Path) -> dict[str, str]:
    """What a postgres grader reads, from the attempt's ``postgres.json``."""
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        raise GradeError(f"mcpmark: no readable {path.name}: {err}") from None
    if not (
        isinstance(info, dict)
        and all(isinstance(info.get(key), str) for key in ("host", "user", "database"))
        and isinstance(info.get("port"), int)
        and not isinstance(info.get("port"), bool)
    ):
        raise GradeError(f"mcpmark: {path.name} does not name a database")
    return {
        "POSTGRES_HOST": info["host"],
        "POSTGRES_PORT": str(info["port"]),
        "POSTGRES_DATABASE": info["database"],
        "POSTGRES_USERNAME": info["user"],
        "POSTGRES_PASSWORD": "",
    }
