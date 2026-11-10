"""MCPMark (https://github.com/eval-sys/mcpmark): its `filesystem` tasks.

Each task is ``tasks/filesystem/<level>/<category>/<task>/`` with
``meta.json``, ``description.md`` (the prompt) and ``verify.py`` (the
grader). An attempt starts from the category's initial-state zip, unpacked
into ``<attempt>/state/<category>/``, with the files' modification times
kept (some tasks read them); the filesystem server serves that directory,
and ``verify.py`` grades what is left there, with ``FILESYSTEM_TEST_DIR``
naming it. Postgres tasks come later (ruling 2 on #259).
"""

from __future__ import annotations

import json
import os
import time
import zipfile
from collections.abc import Iterable
from pathlib import Path

from callgate_bench.containers import ServerSpec
from callgate_bench.suites.base import GradeError, Suite, SuiteTask
from callgate_bench.suites.inprocess import run_script


class McpMark(Suite):
    name = "mcpmark"
    parts = ("filesystem",)

    def _task_dirs(self) -> Iterable[Path]:
        base = self.root / "tasks" / "filesystem"
        return sorted(p.parent for p in base.glob("*/*/*/meta.json"))

    def load_tasks(self) -> list[SuiteTask]:
        tasks = []
        for directory in self._task_dirs():
            level, category, task = directory.parts[-3:]
            meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
            tasks.append(
                SuiteTask(
                    id=f"filesystem/{level}/{category}/{task}",
                    prompt=(directory / "description.md").read_text(encoding="utf-8"),
                    meta={
                        "service": "filesystem",
                        "category": category,
                        "difficulty": meta.get("difficulty"),
                        "directory": directory,
                    },
                )
            )
        return tasks

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """MCPMark's filesystem service: the reference filesystem server,
        serving the task's state at ``/work``, with no network."""
        category = task.meta["category"]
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

    def prepare(self, task_id: str, attempt_dir: Path) -> Path:
        """Unpacks the task's initial state into ``attempt_dir/state``;
        returns the directory the filesystem server serves."""
        task = self.task(task_id)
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

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        task = self.task(task_id)
        test_dir = Path(attempt_dir) / "state" / task.meta["category"]
        if not test_dir.is_dir():
            raise GradeError(f"mcpmark: the attempt has no final state at {test_dir}")
        run = run_script(
            task.meta["directory"] / "verify.py", {"FILESYSTEM_TEST_DIR": str(test_dir)}
        )
        return run.passed
