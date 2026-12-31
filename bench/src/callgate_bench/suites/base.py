"""What every suite adapter has: its pin, its tasks, and grading."""

from __future__ import annotations

import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from callgate_bench.containers import ServerSpec, image_ref

VENDORED = Path(__file__).resolve().parents[3] / "suites"
# What the model is told in every utility suite, the task's own text aside.
SYSTEM = (
    "You are an agent working on a task with the tools you have. Use them to do"
    " the task, then reply with your final answer and nothing else."
)


# How the `harness_error` of an attempt the harness ran to its end and could
# not grade starts. The runner and the grader's child write it, and `bench
# report` takes a grade given again for such an attempt and for no other
# harness error (#702, 8169615174).
GRADING_ERROR = "grading: "


class GradeError(RuntimeError):
    """An attempt cannot be graded: its recording is missing or does not
    match. The runner records it as a ``harness_error``, never a pass
    (ruling 2 on #259)."""


def judge_request(messages: Any) -> tuple[str, str] | None:
    """The system prompt and the user text of a recorded judge request, when
    ``messages`` has the shape a judged suite's ``judge_messages`` builds: a
    system message with text content, then a user message with one text
    block. ``None`` for any other shape. A ``judge.json`` is read back from
    disk, so ``grade`` and ``bench regrade`` check it before using it (the
    tester's review of ``c4424f2`` on #259)."""
    if not isinstance(messages, list) or len(messages) != 2:
        return None
    system, user = messages
    if not (
        isinstance(system, dict)
        and system.get("role") == "system"
        and isinstance(system.get("content"), str)
    ):
        return None
    if not (isinstance(user, dict) and user.get("role") == "user"):
        return None
    content = user.get("content")
    if not (
        isinstance(content, list)
        and len(content) == 1
        and isinstance(content[0], dict)
        and content[0].get("type") == "text"
        and isinstance(content[0].get("text"), str)
    ):
        return None
    return system["content"], content[0]["text"]


@dataclass(frozen=True)
class SuiteTask:
    """One task of a suite."""

    id: str
    prompt: str
    meta: dict[str, Any] = field(default_factory=dict)


class Held:
    """What an attempt holds while it runs and is graded (``Suite.hold``): a
    database on the round's server, for MCPMark's postgres tasks."""

    def end_conversation(self) -> None:
        """The model is done: nothing reaches what is held any more."""

    def close(self) -> list[str]:
        """Releases what is held, whatever happened; returns what failed."""
        return []


class Suite:
    """A vendored suite. Subclasses set ``name`` and implement
    ``load_tasks``, ``servers`` and ``grade``."""

    name: str = ""
    system: str = SYSTEM
    # Graded by a model judge (ruling 3 on #259): the runner asks the round's
    # `[judge]` once per attempt and records the answer for `grade`.
    judged: bool = False
    # The hosts a server of the suite that needs the internet may reach,
    # by name, through the egress proxy; every other host is refused (#12,
    # ruling 8010989528, point 5). `"public"` (containers.PUBLIC): any public
    # host, for a suite on the harness's open-web list alone (#450).
    egress_hosts: tuple[str, ...] | str = ()

    def tool_result_problem(self, results: list[str]) -> str | None:
        """Why the harness, not the model, is to blame for the attempt, from
        the text of each tool result it got (``results``), or None. Such an
        attempt is a ``harness_error``, its grade kept beside it (#12)."""
        return None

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

    # The images the suite's servers run from: bench/containers/<suite>/<part>/.
    parts: tuple[str, ...] = ()

    def image(self, part: str) -> str:
        """The image built from ``bench/containers/<suite>/<part>/``."""
        return image_ref(self.name, part)

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """The servers an attempt of ``task`` gets, by name."""
        raise NotImplementedError

    def prepare(self, task_id: str, attempt_dir: Path) -> None:
        """Writes the task's initial state into ``attempt_dir``; nothing by default."""

    def hold(self, task_id: str, attempt_dir: Path, config: Any) -> Held | None:
        """After ``prepare``, before the servers start: what the attempt holds
        until it is graded, made for the round ``config``; ``None`` by
        default. The runner calls the result's ``end_conversation`` when
        the conversation ends and its ``close`` after grading, whatever
        happened. Raises ``GradeError`` when it cannot, having released what
        it made."""
        return None

    def finish(self, task_id: str, attempt_dir: Path) -> None:
        """After the attempt, before it is listed and graded: writes what
        grading needs that only a live source gives (a recording), so
        ``grade`` reads the directory alone. Nothing by default; raises
        ``GradeError`` when it cannot."""

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        raise NotImplementedError

    def graded(self, task_id: str, attempt_dir: Path) -> tuple[bool, str | None]:
        """``grade``, with the cause of a failed grade when the suite names
        one (#551): a short text of the suite's own, never the model's
        answer, an exception's text or a value the grader read. None by
        default."""
        return self.grade(task_id, attempt_dir), None

    def grade_judge_record(self, task_id: str, record: Any, where: Path) -> bool:
        """A judged suite's verdict on ``record``, a judge record not written
        yet, as ``grade`` gives it once ``record`` is ``where``
        (``judge.json``). ``bench regrade`` logs the verdict before it
        writes the record (#259). Raises ``GradeError`` when ``record`` is
        not this task's."""
        raise GradeError(f"{self.name} is not judged")
