"""What every suite adapter has: its pin, its tasks, and grading."""

from __future__ import annotations

import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VENDORED = Path(__file__).resolve().parents[3] / "suites"


class GradeError(RuntimeError):
    """An attempt cannot be graded: its recording is missing or does not
    match. The runner records it as a ``harness_error``, never a pass
    (ruling 2 on #259)."""


@dataclass(frozen=True)
class SuiteTask:
    """One task of a suite."""

    id: str
    prompt: str
    meta: dict[str, Any] = field(default_factory=dict)


class Suite:
    """A vendored suite. Subclasses set ``name`` and implement
    ``load_tasks`` and ``grade``."""

    name: str = ""

    @property
    def root(self) -> Path:
        return VENDORED / self.name

    def pin(self) -> dict[str, Any]:
        path = self.root / "PIN.toml"
        try:
            return tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise GradeError(f"{self.name}: no readable pin at {path}: {error}") from error

    @property
    def source(self) -> str:
        return str(self.pin()["source"])

    @property
    def commit(self) -> str:
        return str(self.pin()["commit"])

    def load_tasks(self) -> Iterable[SuiteTask]:
        raise NotImplementedError

    def task(self, task_id: str) -> SuiteTask:
        for task in self.load_tasks():
            if task.id == task_id:
                return task
        raise GradeError(f"{self.name} has no task {task_id!r}")

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        raise NotImplementedError
