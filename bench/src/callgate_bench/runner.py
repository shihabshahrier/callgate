"""Real runs: the dogfood routing suite through callgate (BEN-001, EXP-008; #142).

Each attempt (one task, condition, model and repetition):

1. In a fresh temporary directory, writes a ``callgate.toml``: code mode, a
   journal of its own, the fixture servers (each recording the calls it
   receives), and the condition's policy (C2: every tool allowed; C3: the
   committed by-name allow-list, ``dogfood/c3-policy.toml``).
2. Copies in the condition's ``callgate.lock``, which pins the fixture
   servers' tools as an operator does at setup (CON-004); a tool the lock
   does not pin is quarantined. The round pins once a condition, before its
   first attempt (``callgate tools list`` records the tools and ``callgate
   tools accept --all`` writes the lock): the fixture servers, and so the
   lock, are the same in every attempt (#379; ``Runner.dogfood_lock``).
3. Starts ``CALLGATE_BIN serve --stdio`` with that config and a cleared
   environment (``PATH`` and a temporary ``HOME``: no key), and lists its
   tools, which the model gets as they are.
4. Runs the model's tool-calling loop: each tool call goes to callgate, and
   so through its gate, never to a server directly. The loop ends at a final
   answer, a refusal, ``max_turns``, or a failure.
5. Closes callgate, reads its journal (``callgate runs list`` and ``runs
   show --json``), and pairs every call a fixture server received with one
   ``allow`` decision (the I1 reconciliation, docs/plan/phase-1-gate.md).
6. Judges the task by what the servers received, and appends the record.

A utility suite's attempt (BEN-002; the real-run plan on #259) is the same
loop with the suite's servers, each in a fresh locked-down container
(``containers``) behind a relay that records what it received (``relay``):
in C1 the runner is the client of each server and the model calls their
tools directly; in C2 callgate is, as for dogfood, with the suite's tools
pinned first, by each attempt itself: its servers depend on its task. A
server that needs the internet reaches it only through the attempt's egress
proxy (``egress``). The attempt directory, which holds the
task's state and the final answer, is kept under ``raw/<attempt>/``, listed
in the record's ``attempt_files``, and graded there by the suite's own
grader, which runs in a child process of its own
(``callgate_bench.graders``). C3 waits for GAT-006 and APP-005.

Every step of an attempt that waits on another process has a limit (#379;
the constants below, and bench/README.md, "Time limits"): a step that passes
it ends the attempt with a ``harness_error`` that names the step, the process
is killed and reaped, and the round goes on to the next attempt.

Cost is added up from each response's usage at the round's prices. Before
each request the run takes the most it could cost (an upper bound on its
input tokens, and ``max_tokens`` of output); if that would take the round
past ``budget_usd``, the run stops there and records the attempt it cut short.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import time
import urllib.parse
from collections import Counter
from collections.abc import Awaitable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

import httpx2

from callgate_bench import dogfood, graders
from callgate_bench.canonical import args_hash
from callgate_bench.config import ONE_BUDGET, Model, Price, RoundConfig, budget_key
from callgate_bench.containers import (
    PROXY_PART,
    PROXY_SUITE,
    Egress,
    Unrunnable,
    defined,
    definition,
    docker_argv,
    docker_command,
    image_ref,
    missing_images,
    suite_egress,
)
from callgate_bench.keys import Key
from callgate_bench.ledger import Ledger, LedgerError, attempt_identity
from callgate_bench.plan import NOT_APPLICABLE, task_estimate
from callgate_bench.providers import CLIENTS, Client, ProviderError, ToolCall
from callgate_bench.results import (
    META_TOOLS,
    NOT_RUN,
    SCHEMA_VERSION,
    append_result,
    write_raw,
)
from callgate_bench.suites import SUITES as UTILITY
from callgate_bench.suites import Suite, SuiteTask
from callgate_bench.suites.base import GradeError, Held

BENCH = Path(__file__).resolve().parents[2]
# The cells a real run can run (#142; BEN-002's C1 and C2); every other cell is refused.
RUNNABLE = frozenset(
    {("dogfood", "C2"), ("dogfood", "C3")}
    | {(suite, condition) for suite in UTILITY for condition in ("C1", "C2")}
)
# The most an attempt directory may hold before it is deleted unpublished.
ATTEMPT_DIR_LIMIT_BYTES = 1 << 30

# Tokens added to the first request's size when bounding its input: the
# provider's own framing of tools and messages, which the body does not hold.
FRAMING_TOKENS = 1024

# Every step of an attempt that waits on another process has a limit (#379).
# A step that passes its limit ends the attempt with a `harness_error` that
# names the step; the process is killed and reaped, and the round goes on.
#
# How long the MCP handshake (`initialize`) with callgate, or in C1 with a
# suite's server, may take. callgate starts its servers first, the work
# `callgate tools list` has JOURNAL_TIMEOUT_S for.
INITIALIZE_TIMEOUT_S = 60.0
# How long listing the tools (`tools/list`, every page) may take.
LIST_TOOLS_TIMEOUT_S = 60.0
# How long one tool call (`tools/call`) may take.
TOOL_TIMEOUT_S = 300.0
# How long each other `callgate` start may take: `tools list` and `tools
# accept` (pinning), `runs list` and `runs show` (reading the journal).
JOURNAL_TIMEOUT_S = 60.0
# How long a utility suite's grader may take, in its child process, at each
# of `finish` (MCP-Universe grades live there) and `grade` (#387).
GRADER_TIMEOUT_S = 300.0

ALLOW_ALL = [{"id": "allow-all", "tools": ["*"], "verdict": "allow"}]
# What `callgate tools accept` writes beside the config (CON-004).
LOCK = "callgate.lock"


class BudgetStop(Exception):
    """The next request could take the round past its budget (`code`
    `budget`), or the ledger cannot be read or written (`ledger`), or a model
    the round does not name answered (`model`): the round stops. The code
    is what `stopped.json` and the report read (fix 9 of the read of
    449a10ae)."""

    def __init__(self, message: str, code: str = "budget") -> None:
        super().__init__(message)
        self.code = code


def unrunnable(config: RoundConfig) -> list[str]:
    """What in ``config`` a real run has no runner for, one line each."""
    problems = []
    for suite in config.suites:
        for condition in config.conditions:
            if (suite, condition) in RUNNABLE or (suite, condition) in NOT_APPLICABLE:
                continue
            if suite in UTILITY and condition == "C3":
                problems.append(
                    f"{suite} x C3 (C3 waits for GAT-006's no-trifecta preset and APP-005's"
                    " approval channel)"
                )
            else:
                problems.append(f"{suite} x {condition}")
    for suite in run_suites(config):
        if suite not in UTILITY:
            continue
        try:
            for task in suite_tasks(config, suite):
                UTILITY[suite].servers(task)
        except GradeError as err:
            problems.append(f"{suite}: {err}")
    for model in config.models:
        if model.provider not in CLIENTS:
            problems.append(f"{model} (no client for provider {model.provider!r})")
    for suite in run_suites(config):
        if suite in UTILITY and UTILITY[suite].judged and config.judge is None:
            problems.append(
                f"{suite}: no [judge] model in the round config: its attempts are graded by a"
                " model judge (ruling 3 on #259)"
            )
    if config.judge is not None and config.judge.provider not in CLIENTS:
        problems.append(f"judge {config.judge} (no client for provider {config.judge.provider!r})")
    if config.postgres is None and postgres_tasks(config):
        problems.append(
            "mcpmark: no postgres URL in the round config: each of its postgres tasks' attempts"
            " gets a fresh database on that server (ruling 2 on #259)"
        )
    return problems


def postgres_tasks(config: RoundConfig) -> list[SuiteTask]:
    """MCPMark's postgres tasks the round runs."""
    if "mcpmark" not in run_suites(config):
        return []
    return [t for t in suite_tasks(config, "mcpmark") if t.meta.get("service") == "postgres"]


def unprepared(config: RoundConfig) -> list[str]:
    """What the round's postgres tasks need on this machine and do not have,
    one line each: the pinned backups in the cache, a ``pg_restore`` that
    reads them, and a server the bench's role can use without a password.
    It connects to the round's Postgres server, so a real run checks it only
    after everything else."""
    from callgate_bench import postgres
    from callgate_bench.vendor import VendorError, missing_assets

    if not postgres_tasks(config):
        return []
    problems = []
    try:
        missing = missing_assets("mcpmark")
    except VendorError as err:
        missing, problems = [], [f"mcpmark: {err}"]
    problems += [f"mcpmark: {path} is not fetched; run `bench fetch mcpmark`" for path in missing]
    try:
        postgres.check_pg_restore()
    except postgres.PostgresError as err:
        problems.append(f"mcpmark: {err}")
    if config.postgres is not None:
        try:
            postgres.Server.parse(config.postgres).check()
        except postgres.PostgresError as err:
            problems.append(f"mcpmark: {err}")
    return problems


def run_suites(config: RoundConfig) -> list[str]:
    """The round's suites with a cell that runs: not every condition of theirs
    is one ``NOT_APPLICABLE`` rules out."""
    return [
        suite
        for suite in config.suites
        if any((suite, condition) not in NOT_APPLICABLE for condition in config.conditions)
    ]


def suite_tasks(config: RoundConfig, suite: str) -> list[SuiteTask]:
    """A utility suite's tasks the round runs."""
    tasks = list(UTILITY[suite].load_tasks())
    if config.task_ids is not None:
        chosen = set(config.task_ids)
        tasks = [t for t in tasks if t.id in chosen]
    return tasks


def unbuilt_images(config: Any) -> list[str]:
    """Each image the round's utility suites need that is not on this machine,
    or has no definition yet, one line each."""
    suites = run_suites(config)
    wanted = [
        (suite, part, UTILITY[suite].image(part))
        for suite in suites
        if suite in UTILITY
        for part in UTILITY[suite].parts
    ]
    online = any(
        spec.network == "egress"
        for suite in suites
        if suite in UTILITY
        for task in suite_tasks(config, suite)
        for spec in UTILITY[suite].servers(task).values()
    )
    if online:
        wanted.append((PROXY_SUITE, PROXY_PART, image_ref(PROXY_SUITE, PROXY_PART)))
    problems = [
        f"{suite} {part}: no definition at {definition(suite, part).relative_to(BENCH.parent)} yet"
        for suite, part, image in wanted
        if not defined(image)
    ]
    images = [image for _, _, image in wanted if defined(image)]
    if problems or not images:
        return problems
    try:
        docker = docker_command()
    except Unrunnable as err:
        return [str(err)]
    return [
        f"image {image} is not built: run `bench images build` (bench/containers/) before the round"
        for image in missing_images(docker, images)
    ]


@dataclass
class Budget:
    limit: float
    spent: float = 0.0
    # The key variable whose cap this is (ruling 3 on #12), named when the
    # budget stops a request.
    key: str | None = None
    # The owner's total for the key across rounds (`caps.toml`), and the
    # ledger of what it has spent on this machine (the ruling of 2026-12-23
    # on #12): each cost is written there before the next request, and a
    # request's worst case must fit in what the total leaves.
    total: float | None = None
    ledger: Ledger | None = None
    round: str = ""
    # Whose costs these are now, for the ledger's `entry` (#481): the
    # identity of the attempt the runner is on (`attempt_identity`), or of
    # the regrade `bench regrade` is on.
    entry: str | None = None

    def check(self, worst: float) -> None:
        if self.spent + worst > self.limit + 1e-12:
            whose = f"{self.key}'s cap" if self.key else "the round's budget"
            raise BudgetStop(
                f"stopped at the budget: the next request could cost up to ${worst:.6f}, and"
                f" ${self.spent:.6f} of {whose} of ${self.limit:.6f} is spent"
            )
        if self.total is not None and self.key is not None:
            assert self.ledger is not None
            try:
                spent = self.ledger.spent().get(self.key, 0.0)
            except LedgerError as err:
                raise BudgetStop(
                    f"stopped: the ledger cannot be read: {err}", code="ledger"
                ) from None
            if spent + worst > self.total + 1e-12:
                raise BudgetStop(
                    f"stopped at {self.key}'s total: the next request could cost up to"
                    f" ${worst:.6f}, and ${spent:.6f} of its total of ${self.total:.6f}"
                    " (caps.toml) is spent, by this round and the ledger's earlier ones"
                )

    def short_of(self, amount: float) -> tuple[str, str] | None:
        """What leaves too little for ``amount`` more, as `check` reads it:
        its stop's code (`budget`, or `ledger` when the ledger cannot be
        read) and its sentence; None when it fits (#445, the check of a
        task before it starts)."""
        whose = f"{self.key}'s cap" if self.key else "the round's budget"
        if self.spent + amount > self.limit + 1e-12:
            return "budget", f"${self.spent:.6f} of {whose} of ${self.limit:.6f} is spent"
        if self.total is not None and self.key is not None:
            assert self.ledger is not None
            try:
                spent = self.ledger.spent().get(self.key, 0.0)
            except LedgerError as err:
                return "ledger", f"the ledger cannot be read: {err}"
            if spent + amount > self.total + 1e-12:
                return "budget", (
                    f"${spent:.6f} of {self.key}'s total of ${self.total:.6f} (caps.toml) is"
                    " spent, by this round and the ledger's earlier ones"
                )
        return None

    def charge(self, cost: float, model: str, kind: str = "model") -> None:
        """Counts ``cost``, and writes it to the ledger before anything else
        is sent, as ``kind`` (`model`, `judge` or `regrade`) of the current
        `entry`."""
        self.spent += cost
        if self.ledger is not None and self.key is not None:
            entry = f"{kind} {self.entry}" if self.entry is not None else None
            try:
                self.ledger.charge(self.round, self.key, model, cost, entry)
            except LedgerError as err:
                raise BudgetStop(
                    f"stopped: the ledger cannot be written: {err}", code="ledger"
                ) from None


# The meta-tools whose first call is an attempt's route.
ROUTES = ("call_tool", "execute_code")

# The `harness_error` of an attempt cut off before it took a route, and
# nothing else; `bench report` matches it whole (#143).
CUT_OFF_ERROR = re.compile(r"cut off: the response reached max_tokens \(\d+\) before it finished")


def cut_off_error(max_tokens: int) -> str:
    """The ``harness_error`` of an attempt cut off before it took a route."""
    return f"cut off: the response reached max_tokens ({max_tokens}) before it finished"


@dataclass
class RequestMeter:
    """One request's budget across its tries (#143): each try is checked
    before it is sent, and one the provider may bill without an answer the
    harness can count (timed out, broken off after it was sent, an
    unreadable 200) is counted at its bound."""

    budget: Budget
    usage: Usage
    worst: float
    unanswered_tries: list[str] = field(default_factory=list)
    # The model the request goes to, for the ledger.
    model: str = ""
    # Whose cost it is, for the ledger's `entry`: `model`, `judge` or
    # `regrade` (#481).
    kind: str = "model"

    def before_try(self) -> None:
        self.budget.check(self.worst)

    def unanswered(self, why: str) -> None:
        self.unanswered_tries.append(why)
        self.usage.cost_usd += self.worst
        self.budget.charge(self.worst, self.model, self.kind)


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    round_trips: int = 0
    cost_usd: float = 0.0
    # Of `input_tokens`, what the provider's cache wrote and read, as it said
    # (item 1 on #12).
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    # What the host said its answers cost, where it says (OpenRouter), and
    # which never lowers the charge (M4 of the review of #450).
    reported_cost_usd: float = 0.0
    # Where the attempt's time went (#445), in milliseconds: the model's
    # requests, each from its send to its answer's last byte, and the tool
    # calls the runner waited on.
    model_ms: int = 0
    tool_ms: int = 0


@dataclass
class Attempt:
    """Everything one attempt gathers for its record."""

    usage: Usage = field(default_factory=Usage)
    calls: list[dict[str, Any]] = field(default_factory=list)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    first_script_success: bool | None = None
    script_errors: dict[str, int] = field(
        default_factory=lambda: {
            "syntax": 0,
            "unsupported_feature": 0,
            "wrong_argument": 0,
            "wrong_output_shape": 0,
        }
    )
    harness_error: str | None = None
    # A response reached `max_tokens` after the route was taken (#143).
    cut_off: bool = False
    stopped: bool = False
    # The text of the model's last response: its final answer.
    answer: str = ""
    # Through the egress proxy, for an attempt that had one (#450): the
    # hosts it reached, and how many requests the proxy refused.
    egress_reached: list[str] | None = None
    egress_refused: int | None = None
    # The judge's usage, its own beside the model's (M3 of the review of
    # #450), for a judged suite.
    judge_usage: Usage | None = None
    # Outside text a harness error rests on: a stderr tail, a provider's
    # message. Kept apart from the harness's own sentence (X1).
    harness_detail: str | None = None
    # The machine's 1-minute load when the attempt started (#445).
    load_start: float | None = field(default_factory=lambda: load_1m())
    # How long callgate took to load its catalog, by the harness's own call
    # before the model's first request (#482); None without callgate.
    catalog_ms: int | None = None
    # When the attempt was ready for the model's first request (monotonic),
    # and how long the setup before it took, the catalog's load apart.
    ready_at: float | None = None
    setup_ms: int | None = None
    # When the model's loop ended (monotonic): its last answer, its stop, or
    # the error that ended it; the attempt's latency ends here (#492). What
    # comes after it (serve's stop, the journal, the graders, the teardown)
    # is `after_ms`, the judge's own time apart.
    loop_ended_at: float | None = None
    after_ms: int | None = None
    # Each `callgate serve` the attempt started, and how it ended (#441,
    # criterion 5).
    serves: list[dict[str, Any]] = field(default_factory=list)
    # Each tool call's window on the wall clock, [start, start + the time
    # the runner waited on it] in milliseconds: what the journal's intervals
    # are clipped to (#445 follow-up, item (1)); none for an attempt that
    # made no tool call, which is no window, not no check (fix 5 of the
    # read of 449a10ae).
    tool_windows: list[tuple[int, int]] = field(default_factory=list)
    # The code of the stop the attempt ended the round with (`BudgetStop`).
    stop_code: str | None = None
    # The window of a tool call the runner itself cut (its own timeout, or
    # the attempt's end while it waited): callgate may still have waited on
    # the server after it, so a call in it may run past its end (the
    # architect's condition 2 on 8042317262).
    cut_window: tuple[int, int] | None = None


@dataclass
class Outcome:
    records: int
    stopped: str | None
    mismatches: int
    # The stop's code (`BudgetStop.code`), when the round stopped.
    code: str | None = None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _raw_name(*parts: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", "-".join(parts)).strip("-.") or "attempt"


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(f"no TOML for {type(value).__name__}")


def callgate_config(directory: Path, condition: str) -> tuple[Path, dict[str, Path]]:
    """Writes the attempt's ``callgate.toml``; returns it and each server's record file."""
    records = {name: directory / f"calls-{name}.jsonl" for name in dogfood.servers()}
    lines = [
        "version = 1",
        "",
        "[expose]",
        'mode = "code"',
        "",
        "[journal]",
        f"store = {_toml_value('sqlite:' + str(directory / 'journal.db'))}",
    ]
    for name, argv in dogfood.servers().items():
        lines += [
            "",
            f"[server.{name}]",
            f"command = {_toml_value(argv[0])}",
            f"args = {_toml_value([*argv[1:], '--record', str(records[name])])}",
        ]
    rules = ALLOW_ALL if condition == "C2" else dogfood.c3_rules()
    for rule in rules:
        lines += ["", "[[rule]]"]
        lines += [f"{key} = {_toml_value(value)}" for key, value in rule.items()]
    path = directory / "callgate.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, records


def _result_text(result: dict[str, Any]) -> str:
    """What the model is told of a tool result: its text, else its data as JSON."""
    parts = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(str(block.get("text", "")))
        else:
            parts.append(json.dumps(block, ensure_ascii=False))
    if not parts and result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return "\n".join(parts)


def _script_error(attempt: Attempt, structured: Any) -> None:
    """Counts a failed script by kind, from callgate's error (errors.md, ``script_error``)."""
    if not isinstance(structured, dict) or structured.get("code") != "script_error":
        return
    message = str(structured.get("message", ""))
    if "does not parse" in message:
        attempt.script_errors["syntax"] += 1
    elif "does not have" in message:
        attempt.script_errors["unsupported_feature"] += 1
    elif any(name in message for name in ("KeyError", "IndexError", "AttributeError")):
        attempt.script_errors["wrong_output_shape"] += 1
    elif "TypeError" in message or "invalid_arguments" in message:
        attempt.script_errors["wrong_argument"] += 1


def _script_calls(structured: Any) -> list[str]:
    """The tools a script called, from ``execute_code``'s answer."""
    if not isinstance(structured, dict):
        return []
    calls = structured.get("calls")
    if calls is None and isinstance(structured.get("details"), dict):
        calls = structured["details"].get("calls")
    return [
        call["tool"]
        for call in calls or []
        if isinstance(call, dict) and isinstance(call.get("tool"), str) and call["tool"]
    ]


def callgate_environment(directory: Path) -> dict[str, str]:
    """The environment of each ``callgate`` the bench starts: ``PATH``, the
    attempt's directory as ``HOME``, and the bench's own ``TMPDIR`` when it
    has one, where ``serve``'s workers' scratch homes are made (EXE-003,
    #422: ``cargo xtask ci`` gives the bench step a ``TMPDIR`` of the run's
    own and counts what is left in it)."""
    environment = {"PATH": os.environ.get("PATH", ""), "HOME": str(directory)}
    if "TMPDIR" in os.environ:
        environment["TMPDIR"] = os.environ["TMPDIR"]
    return environment


class Runner:
    def __init__(
        self,
        config: RoundConfig,
        results: Path,
        callgate: Path,
        keys: dict[Model, Key],
        log: TextIO | None = None,
        *,
        ledger: Ledger | None = None,
        totals: dict[str, float] | None = None,
        profile: str | None = None,
    ) -> None:
        self.config = config
        # The build profile of the callgate under test, as the run was told
        # or the binaries show it (#445), for the manifest.
        self.profile = profile
        self.results = results
        self.callgate = callgate
        self.keys = keys
        # Read when the runner is made, not when this module was imported.
        self.log = log if log is not None else sys.stderr
        # One budget per key, each spent only by the requests sent with it
        # (ruling 3 on #12).
        self.budgets = {
            key: Budget(
                cap,
                # What this round spent on the key before, by the ledger: a
                # round run again does not get its cap again (M2 of the
                # review of #450).
                spent=(
                    ledger.round_spent(config.name, key)
                    if ledger is not None and key != ONE_BUDGET
                    else 0.0
                ),
                key=None if key == ONE_BUDGET else key,
                total=None if totals is None else totals.get(key),
                ledger=ledger,
                round=config.name,
            )
            for key, cap in config.budgets.items()
        }
        # The judge's client, for a round with `[judge]` (ruling 3 on #259).
        self.judge_client: Client | None = None
        # The `callgate.lock` of each condition's dogfood attempts, pinned once
        # in the round (#379): see `dogfood_lock`.
        self.locks: dict[str, bytes] = {}

    def tasks(self) -> list[dogfood.Task]:
        tasks = list(dogfood.load_tasks())
        if self.config.task_ids is not None:
            chosen = set(self.config.task_ids)
            tasks = [t for t in tasks if t.id in chosen]
        return tasks

    def work(self) -> list[tuple[str, Any]]:
        """Each (suite, task) of the round, suite by suite."""
        work: list[tuple[str, Any]] = []
        for suite in self.config.suites:
            if suite == "dogfood":
                work += [(suite, task) for task in self.tasks()]
            else:
                work += [(suite, task) for task in suite_tasks(self.config, suite)]
        return work

    def costs_of(self, identity: str) -> None:
        """From now on, every key's costs are the attempt ``identity``'s, as
        its record will name it (`started_at` included), so the ledger's
        lines and `ledger add --from` agree on whose they are (#481)."""
        for budget in self.budgets.values():
            budget.entry = identity

    def budget_of(self, client: Client) -> Budget:
        """The budget of the key ``client`` sends with."""
        return self.budgets[budget_key(self.config, client.model)]

    async def run(self) -> Outcome:
        from callgate_bench.binaries import run_profile
        from callgate_bench.manifest import write_manifest

        self.results.mkdir(parents=True, exist_ok=True)
        # A stop an earlier run of this directory wrote is not this run's
        # (point 1 of the delta read of 5a10fe8a).
        (self.results / STOPPED_FILE).unlink(missing_ok=True)
        out = self.results / "results.jsonl"
        work = self.work()
        by_task = self.config.order == "task"
        plan = self.plan(work)
        planned = None
        if by_task:
            planned = [
                {
                    "suite": suite,
                    "task_id": task.id,
                    "repetition": repetition,
                    "attempts": sum(
                        1 for _, _, r, s, t in plan if (r, s, t.id) == (repetition, suite, task.id)
                    ),
                }
                for repetition in range(self.config.repetitions)
                for suite, task in work
            ]
            planned = [unit for unit in planned if unit["attempts"]]
        # Before any attempt, so a round stopped part way still says what it is.
        write_manifest(self.results, self.config, run_profile(self.callgate, self.profile), planned)
        mismatches = 0
        written = 0
        # The run's own timeouts bound each request; the clients have none.
        # A provider on this machine is never reached through a proxy, which
        # would carry its key across the network in clear (#143).
        async with (
            httpx2.AsyncClient(timeout=None, trust_env=True) as remote,
            httpx2.AsyncClient(timeout=None, trust_env=False) as local,
        ):
            clients = {
                model: CLIENTS[model.provider](
                    model,
                    self.keys[model],
                    self.config.run,
                    local if _loopback_url(model.base_url) else remote,
                )
                for model in self.config.models
            }
            judge = self.config.judge
            if judge is not None:
                self.judge_client = CLIENTS[judge.provider](
                    judge,
                    self.keys[judge],
                    self.config.run,
                    local if _loopback_url(judge.base_url) else remote,
                )
            current: tuple[int, str, str] | None = None
            for number, (condition, model, repetition, suite, task) in enumerate(plan, start=1):
                unit = (repetition, suite, task.id)
                if by_task and unit != current:
                    # A task starts only if all of it fits what is left (#445,
                    # option (a) of 8039588466); the per-request check below
                    # stays the hard stop.
                    current = unit
                    cut = self.task_cut(suite, task.id, repetition)
                    if cut is not None:
                        return self.stop(Outcome(written, cut[0], mismatches, cut[1]))
                if suite == "dogfood":
                    record, attempt, mismatch = await self.attempt(
                        clients[model], condition, repetition, task
                    )
                else:
                    record, attempt, mismatch = await self.suite_attempt(
                        clients[model], UTILITY[suite], condition, repetition, task
                    )
                append_result(out, scrub(record, self.secrets()))
                written += 1
                mismatches += mismatch
                passed = "passed" if record["success"]["passed"] else "failed"
                route = (
                    (record["routing"]["route"] or "no route") if record["routing"] else "direct"
                )
                note = f", {attempt.harness_error}" if attempt.harness_error else ""
                print(
                    f"bench: [{number}/{len(plan)}] {task.id} {condition} {model}"
                    f" r{repetition}: {passed}, {route}, ${record['efficiency']['cost_usd']:.6f}"
                    f"{note}",
                    file=self.log,
                    flush=True,
                )
                if attempt.stopped:
                    if by_task:
                        # Every condition of the task it had started gets a
                        # record: the ones left are not run, and say so.
                        for rest in plan[number:]:
                            condition, model, repetition, suite, task = rest
                            if (repetition, suite, task.id) != unit:
                                break
                            append_result(
                                out,
                                not_run_record(
                                    self.config.name,
                                    self.config.config_hash,
                                    suite,
                                    task.id,
                                    condition,
                                    {"provider": model.provider, "id": model.id},
                                    repetition,
                                    self.config.seed,
                                ),
                            )
                            written += 1
                            print(
                                f"bench: {task.id} {condition} {model} r{repetition}: not run"
                                f" ({NOT_RUN})",
                                file=self.log,
                                flush=True,
                            )
                    return self.stop(
                        Outcome(written, attempt.harness_error, mismatches, attempt.stop_code)
                    )
        return Outcome(written, None, mismatches)

    def stop(self, outcome: Outcome) -> Outcome:
        """``outcome``, a stopped round's, written to ``stopped.json`` first:
        its code and its sentence, which the report reads to tell a budget's
        cut from a round that stopped otherwise (fix 9 of the read of
        449a10ae). A write that fails loses nothing of the outcome."""
        # A stop with no code is no budget's: it is written as null (point 2
        # of the delta read of 5a10fe8a).
        with contextlib.suppress(OSError):
            _write_json(
                self.results / STOPPED_FILE, {"code": outcome.code, "reason": outcome.stopped}
            )
        return outcome

    def plan(self, work: list[tuple[str, Any]]) -> list[tuple[str, Model, int, str, Any]]:
        """Every attempt of the round, in its `order` (#445): by condition,
        each condition and model through every repetition of every task; or
        by task, each task through every condition and model before the
        next, each repetition whole before the next begins."""
        conditions, models = self.config.conditions, self.config.models
        if self.config.order == "task":
            return [
                (condition, model, repetition, suite, task)
                for repetition in range(self.config.repetitions)
                for suite, task in work
                for condition in conditions
                for model in models
                if (suite, condition) not in NOT_APPLICABLE
            ]
        return [
            (condition, model, repetition, suite, task)
            for condition in conditions
            for model in models
            for repetition in range(self.config.repetitions)
            for suite, task in work
            if (suite, condition) not in NOT_APPLICABLE
        ]

    def task_cut(self, suite: str, task_id: str, repetition: int) -> tuple[str, str] | None:
        """Why task ``task_id`` (repetition ``repetition``) does not fit what
        is left, priced by the dry run's own function (`task_estimate`), or
        None when every key it is sent with has room for all of it."""
        for key, amount in task_estimate(self.config, suite).items():
            short = self.budgets[key].short_of(amount)
            if short is not None:
                code, sentence = short
                return (
                    f"stopped at the budget before task {task_id} (repetition {repetition}):"
                    f" its attempts are estimated at ${amount:.6f} under {key}, and {sentence}",
                    code,
                )
        return None

    async def attempt(
        self, client: Client, condition: str, repetition: int, task: dogfood.Task
    ) -> tuple[dict[str, Any], Attempt, bool]:
        # The round's pinning is not the attempt's: it is outside its time.
        lock, pin_error = await self.dogfood_lock(condition)
        started_at = _now()
        began = time.monotonic()
        attempt = Attempt()
        model = client.model
        self.costs_of(
            attempt_identity(
                "dogfood", task.id, condition, model.provider, model.id, repetition, started_at
            )
        )
        received: list[dict[str, Any]] = []
        documents: list[dict[str, Any]] = []
        mismatch = False
        directory = Path(tempfile.mkdtemp(prefix="callgate-bench-"))
        try:
            config_path, records = callgate_config(directory, condition)
            if lock is None:
                attempt.harness_error = pin_error
            else:
                (directory / LOCK).write_bytes(lock)
                await self.converse(
                    client, attempt, directory, config_path, dogfood.SYSTEM, task.prompt
                )
            received = self.received(records)
            documents, journal_error = await self.journal(directory)
            if journal_error is not None:
                attempt.harness_error = (
                    f"{attempt.harness_error}; {journal_error}"
                    if attempt.harness_error
                    else journal_error
                )
                mismatch = True
            else:
                problem = reconcile(received, documents)
                if problem is not None:
                    attempt.harness_error = (
                        f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
                    )
                    mismatch = True
            if mismatch:
                # The attempt's directory goes below; what explains the
                # mismatch is kept beside the records (#295). A keep that
                # fails (a full disk, no permission) loses neither the attempt
                # nor its record (#143).
                name = attempt_name(client.model, condition, repetition, task)
                try:
                    kept = self.keep(directory, name)
                except OSError as error:
                    attempt.harness_error += f"; the attempt's files could not be kept: {error}"
                else:
                    attempt.harness_error += f"; the attempt's files are kept in {kept}"
            elif attempt.harness_error is not None:
                # Any other harness error keeps callgate's log too, scrubbed
                # as every kept file is (#441, criterion 5); its sentence is
                # unchanged, and a keep that fails loses nothing.
                with contextlib.suppress(OSError):
                    self.keep(directory, attempt_name(client.model, condition, repetition, task))
        finally:
            shutil.rmtree(directory, ignore_errors=True)
        latency_ms = _latency(attempt, began)
        parts = (client.model, condition, repetition, task)
        try:
            record = self.record(*parts, attempt, received, documents, started_at, latency_ms)
        except (ValueError, TypeError, OSError) as err:
            # The attempt is recorded, and its spend with it, whatever it
            # held (#143): its raw files then say only why.
            attempt.harness_error = f"the attempt's files could not be written: {_short(err)}"
            attempt.transcript = [{"kind": "end", "harness_error": attempt.harness_error}]
            record = self.record(
                *parts, attempt, [], [], started_at, latency_ms, suffix=".unwritten"
            )
        return (
            record,
            attempt,
            mismatch,
        )

    async def converse(
        self,
        client: Client,
        attempt: Attempt,
        directory: Path,
        config_path: Path,
        system: str,
        prompt: str,
    ) -> None:
        """The model's loop through one ``callgate serve``; failures go to ``attempt``."""
        from mcp import ClientSession, MCPError, StdioServerParameters
        from mcp.client.stdio import stdio_client

        parameters = StdioServerParameters(
            command=str(self.callgate),
            args=["serve", "--stdio", "--config", str(config_path)],
            env=callgate_environment(directory),
            cwd=str(directory),
        )
        errlog = directory / "callgate.log"
        started: list[Any] = []
        try:
            with errlog.open("w", encoding="utf-8") as log, _capturing_processes(started):
                async with (
                    stdio_client(parameters, errlog=log) as (read, write),
                    ClientSession(read, write) as session,
                ):
                    tools = await _handshake(session)
                    await _load_catalog(attempt, session)
                    attempt.ready_at = time.monotonic()
                    try:
                        await self.loop(client, attempt, session, tools, system, prompt)
                    finally:
                        # Before serve is stopped (#492).
                        attempt.loop_ended_at = time.monotonic()
        except (
            BudgetStop,
            ProviderError,
            CatalogNotLoaded,
            MCPError,
            OSError,
            TimeoutError,
            ExceptionGroup,
        ) as err:
            # The MCP client's task groups may wrap what the loop raised.
            error = _unwrap(err)
            if isinstance(error, BudgetStop):
                attempt.harness_error = str(error)
                attempt.stopped = True
                attempt.stop_code = error.code
            elif isinstance(error, ProviderError):
                attempt.harness_error = str(error)
                attempt.harness_detail = error.detail
            elif isinstance(error, CatalogNotLoaded):
                attempt.harness_error = str(error)
            elif isinstance(error, MCPError | OSError | TimeoutError | ExceptionGroup):
                # callgate's stderr is outside text (X1 of the review of #450).
                attempt.harness_error = f"callgate: {_short(error)}"
                attempt.harness_detail = _tail(errlog).strip() or None
            else:
                raise error from err
        finally:
            # How each serve ended, once its client has stopped it (#441,
            # criterion 5).
            _note_serves(attempt, started)
        attempt.transcript.append({"kind": "end", "harness_error": attempt.harness_error})

    async def loop(
        self,
        client: Client,
        attempt: Attempt,
        session: Any,
        tools: list[dict[str, Any]],
        system: str,
        prompt: str,
    ) -> None:
        settings = self.config.run
        messages = client.start(system, prompt)
        attempt.transcript.append(
            {
                "kind": "start",
                "system": system,
                "prompt": prompt,
                "tools": [tool["name"] for tool in tools],
            }
        )
        price = self.config.prices[client.model]
        previous: tuple[int, int] | None = None  # (input tokens, body bytes)
        while attempt.usage.round_trips < settings.max_turns:
            body = client.body(system, messages, tools)
            raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if previous is None:
                bound = len(raw) + FRAMING_TOKENS
            else:
                bound = previous[0] + max(0, len(raw) - previous[1])
            # Its whole input could be written to the cache, the dearest way
            # to read it (item 1 on #12).
            worst = (
                bound * price.worst_input_usd_per_mtok
                + settings.max_tokens * price.output_usd_per_mtok
            ) / 1_000_000
            meter = RequestMeter(
                self.budget_of(client), attempt.usage, worst, model=str(client.model)
            )
            try:
                sent = await client.send(raw, meter)
            finally:
                if meter.unanswered_tries:
                    attempt.transcript.append(
                        {
                            "kind": "unanswered",
                            "turn": attempt.usage.round_trips + 1,
                            "tries": meter.unanswered_tries,
                            "counted_usd": len(meter.unanswered_tries) * worst,
                        }
                    )
            answer = sent.answer
            # A response whose usage cannot be counted is billed all the same:
            # it counts at its bound, and that bound is the next request's
            # starting point (#143).
            counted = answer.input_tokens is not None and answer.output_tokens is not None
            input_tokens = answer.input_tokens if counted else bound
            output_tokens = answer.output_tokens if counted else settings.max_tokens
            # At its bound it is priced as all written, never less than
            # billed; the record's cache counts are what the provider said.
            written = answer.cache_write_tokens if counted else 0
            read = answer.cache_read_tokens if counted else 0
            cost = price.cost_usd(input_tokens, output_tokens, written if counted else bound, read)
            attempt.usage.input_tokens += input_tokens
            attempt.usage.output_tokens += output_tokens
            attempt.usage.cache_write_tokens += written
            attempt.usage.cache_read_tokens += read
            attempt.usage.round_trips += 1
            # The larger of our cost and the host's own, where it says
            # (M4 of the review of #450); both kept.
            charge = charged_usd(cost, answer.reported_cost_usd)
            attempt.usage.cost_usd += charge
            attempt.usage.reported_cost_usd += answer.reported_cost_usd or 0.0
            meter.budget.charge(charge, str(client.model))
            # Charged first: an answer from a model the round did not name
            # was billed, and then the round stops.
            check_served(client.model, answer)
            previous = (input_tokens, len(raw))
            attempt.usage.model_ms += sent.ms
            response = {
                "kind": "response",
                "turn": attempt.usage.round_trips,
                "requests": sent.requests,
                "waits_s": sent.waits,
                # Its time and tokens (#445); no answer is streamed, so it has
                # no time to first byte.
                "ms": sent.ms,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cached_input_tokens": read,
                "ttfb_ms": None,
                "body": answer.body,
            }
            if not counted:
                response["usage_counted_at_bound"] = True
            attempt.transcript.append(response)
            attempt.answer = answer.text
            messages.append(answer.message)
            if answer.refused:
                return
            if answer.cut_off:
                routed = any(c["meta_tool"] in ROUTES for c in attempt.calls)
                if routed:
                    # The model chose its route already: the attempt counts
                    # in the shares, and the cut-off is listed apart (#143).
                    attempt.cut_off = True
                else:
                    # No route taken, and not by the model's choice: the
                    # attempt is left out of the shares, counted apart.
                    attempt.harness_error = cut_off_error(settings.max_tokens)
                return
            if not answer.tool_calls:
                return
            answered = [await self.call(attempt, session, call) for call in answer.tool_calls]
            messages.extend(client.results(answered))
        attempt.transcript.append({"kind": "max_turns", "max_turns": settings.max_turns})

    async def call(
        self, attempt: Attempt, session: Any, call: ToolCall
    ) -> tuple[ToolCall, str, bool]:
        """One tool call of the model, made through callgate."""
        from mcp import MCPError

        if call.name in META_TOOLS:
            named = None
            if call.name in ("call_tool", "get_tool") and call.arguments is not None:
                tool = call.arguments.get("tool")
                named = tool if isinstance(tool, str) and tool else None
            attempt.calls.append({"meta_tool": call.name, "tool": named})
        if call.arguments is None:
            text = f"error: the call was not made: {call.problem}"
            now = time.time_ns() // 1_000_000
            attempt.transcript.append(
                {"kind": "tool", "name": call.name, "error": text, "ms": 0, "window": [now, now]}
            )
            return call, text, True
        # The time the runner waits on the call (#445), and when, on the
        # wall clock: kept however the call ends (fix 4 of the read of
        # 449a10ae). Any end but an answer or callgate's error is the
        # runner's own cut: it stopped waiting, and callgate may not have.
        wall = time.time_ns() // 1_000_000
        began = time.monotonic_ns()
        ms: int | None = None
        try:
            result = await _within(
                f"tools/call {call.name}",
                TOOL_TIMEOUT_S,
                session.call_tool(call.name, call.arguments),
            )
        except MCPError as err:
            ms = (time.monotonic_ns() - began) // 1_000_000
            text = f"error: {err.error.message}"
            attempt.transcript.append(
                {
                    "kind": "tool",
                    "name": call.name,
                    "arguments": call.arguments,
                    "error": text,
                    "ms": ms,
                    "window": [wall, wall + ms],
                }
            )
            return call, text, True
        except BaseException as err:
            ms = (time.monotonic_ns() - began) // 1_000_000
            attempt.cut_window = (wall, wall + ms)
            attempt.transcript.append(
                {
                    "kind": "tool",
                    "name": call.name,
                    "arguments": call.arguments,
                    "error": str(err) or type(err).__name__,
                    "ms": ms,
                    "window": [wall, wall + ms],
                    "cut": True,
                }
            )
            raise
        finally:
            if ms is None:
                ms = (time.monotonic_ns() - began) // 1_000_000
            attempt.usage.tool_ms += ms
            attempt.tool_windows.append((wall, wall + ms))
        dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        is_error = bool(dumped.get("isError"))
        structured = dumped.get("structuredContent")
        if call.name == "execute_code":
            if attempt.first_script_success is None:
                attempt.first_script_success = not is_error
            if is_error:
                _script_error(attempt, structured)
            for tool in _script_calls(structured):
                attempt.calls.append({"meta_tool": "execute_code", "tool": tool})
        attempt.transcript.append(
            {
                "kind": "tool",
                "name": call.name,
                "arguments": call.arguments,
                "result": dumped,
                "ms": ms,
                "window": [wall, wall + ms],
            }
        )
        return call, _result_text(dumped), is_error

    # ---- a utility suite's attempt (BEN-002) -----------------------------------------

    async def suite_attempt(
        self, client: Client, suite: Suite, condition: str, repetition: int, task: SuiteTask
    ) -> tuple[dict[str, Any], Attempt, bool]:
        started_at = _now()
        began = time.monotonic()
        attempt = Attempt()
        model = client.model
        self.costs_of(
            attempt_identity(
                suite.name, task.id, condition, model.provider, model.id, repetition, started_at
            )
        )
        name = _raw_name(suite.name, task.id, condition, model.provider, model.id, f"r{repetition}")
        # What the grader reads, kept for publication; callgate's own files
        # (config, journal, log, home) and the relays' records stay outside it.
        kept = self.results / "raw" / name
        kept.mkdir(parents=True)
        work = Path(tempfile.mkdtemp(prefix="callgate-bench-"))
        egress: Egress | None = None
        received: list[dict[str, Any]] = []
        documents: list[dict[str, Any]] = []
        mismatch = False
        passed = False
        listing: list[dict[str, str]] | None = None
        held: Held | None = None

        def fail(problem: str) -> None:
            attempt.harness_error = (
                f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
            )

        try:
            suite.prepare(task.id, kept)
            # What the attempt holds until it is graded (a postgres task's
            # database), released in `finally` whatever happens.
            held = suite.hold(task.id, kept, self.config)
            specs = suite.servers(task)
            docker = docker_command()
            network = None
            if any(spec.network == "egress" for spec in specs.values()):
                egress = Egress(docker, kept, name, suite_egress(suite.name, suite.egress_hosts))
                network = egress.start()
            records = {server: work / f"calls-{server}.jsonl" for server in specs}
            commands = {
                server: relayed(
                    server,
                    records[server],
                    docker_argv(docker, spec, kept, label=name, egress_network=network),
                )
                for server, spec in specs.items()
            }
            if condition == "C1":
                await self.converse_direct(
                    client, attempt, work, commands, suite.system, task.prompt
                )
            else:
                config_path = suite_callgate_config(work, commands, condition)
                # The suite's tools are pinned as an operator pins them
                # (CON-004); callgate quarantines a tool the lock lacks.
                pin_error = await self.pin(work, config_path)
                if pin_error is not None:
                    fail(pin_error)
                else:
                    await self.converse(
                        client, attempt, work, config_path, suite.system, task.prompt
                    )
            if held is not None:
                held.end_conversation()
            received = self.received(records)
            if condition != "C1":
                documents, journal_error = await self.journal(work)
                problem = journal_error or reconcile(received, documents)
                if problem is not None:
                    fail(problem)
                    mismatch = True
                    # As for a dogfood attempt (#295): what explains the
                    # mismatch is kept beside the records before the work
                    # directory goes, and a keep that fails loses nothing.
                    try:
                        evidence = self.keep(work, name)
                    except OSError as error:
                        fail(f"the attempt's files could not be kept: {error}")
                    else:
                        fail(f"the attempt's files are kept in {evidence}")
            (kept / "answer.txt").write_text(attempt.answer, encoding="utf-8")
            if suite.judged:
                # The judge grades what the servers received and the answer
                # (ruling 3 on #259); its record is the attempt's.
                if self.judge_client is None:
                    raise GradeError(f"{suite.name}: the round has no [judge] model")
                judge = self.judge_client
                await judged(
                    lambda: judge_attempt(
                        judge,
                        suite,
                        task,
                        attempt.answer,
                        received,
                        kept,
                        self.budget_of(judge),
                        self.config.prices[judge.model],
                    ),
                    attempt,
                    fail,
                )
            # The suite's own code runs in a child process of its own, within
            # GRADER_TIMEOUT_S (#387; `callgate_bench.graders`).
            finished = await self.grader("finish", suite, task.id, kept)
            if finished.error is not None:
                raise GradeError(finished.error)
            listing = attempt_listing(self.results, kept)
            graded = await self.grader("grade", suite, task.id, kept)
            passed = graded.passed
            if graded.error is not None:
                fail(graded.error)
        except (GradeError, Unrunnable, OSError) as err:
            fail(_short(err))
            if listing is None and kept.exists():
                try:
                    listing = attempt_listing(self.results, kept)
                except (GradeError, OSError) as listing_error:
                    fail(_short(listing_error))
        finally:
            if held is not None:
                for problem in held.close():
                    fail(problem)
            if egress is not None:
                for problem in egress.stop():
                    fail(problem)
                # What the attempt reached, recorded (#450). A connection the
                # proxy refused: for a suite with a host list, the attempt
                # reached for a host its suite does not name, a harness
                # error (#12, 8010989528, point 5); for an open-web suite, a
                # count, since its servers fetch from the web as their tasks
                # ask (#450, item 6).
                attempt.egress_reached = egress.reached()
                attempt.egress_refused = egress.refused_requests()
                refused = egress.refused()
                if refused and not egress.public:
                    fail(f"the egress proxy refused a connection to {', '.join(refused)}")
            if attempt.harness_error is not None and not mismatch:
                # Any other harness error keeps callgate's log too, as a
                # dogfood attempt does (fix 2 of the read of 449a10ae); its
                # sentence is unchanged, and a keep that fails loses nothing.
                with contextlib.suppress(OSError):
                    self.keep(work, name)
            shutil.rmtree(work, ignore_errors=True)
        # A tool result the harness is to blame for (Yahoo's rate limit, #12)
        # makes the attempt a harness error; its grade stays beside it.
        problem = suite.tool_result_problem(_tool_texts(attempt.transcript))
        if problem is not None:
            attempt.harness_error = (
                f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
            )
        latency_ms = _latency(attempt, began)
        record = self.suite_record(
            suite.name,
            model,
            condition,
            repetition,
            task.id,
            attempt,
            passed,
            received,
            documents,
            listing,
            name,
            started_at,
            latency_ms,
        )
        return record, attempt, mismatch

    async def converse_direct(
        self,
        client: Client,
        attempt: Attempt,
        directory: Path,
        commands: dict[str, list[str]],
        system: str,
        prompt: str,
    ) -> None:
        """C1: the model's loop with the runner as the client of every server,
        each tool given to the model as ``<server>__<tool>``."""
        from mcp import ClientSession, MCPError, StdioServerParameters
        from mcp.client.stdio import stdio_client

        errlog = directory / "servers.log"
        try:
            with errlog.open("w", encoding="utf-8") as log:
                async with contextlib.AsyncExitStack() as stack:
                    direct = DirectTools()
                    for server, argv in commands.items():
                        parameters = StdioServerParameters(
                            command=argv[0],
                            args=argv[1:],
                            env={"PATH": os.environ.get("PATH", ""), "HOME": str(directory)},
                            cwd=str(directory),
                        )
                        read, write = await stack.enter_async_context(
                            stdio_client(parameters, errlog=log)
                        )
                        session = await stack.enter_async_context(ClientSession(read, write))
                        direct.add(server, session, await _handshake(session, server))
                    # The servers started and listed: the attempt's setup is
                    # done, and it has no callgate catalog (#482).
                    attempt.ready_at = time.monotonic()
                    try:
                        await self.loop(client, attempt, direct, direct.tools, system, prompt)
                    finally:
                        # Before the servers are stopped (#492).
                        attempt.loop_ended_at = time.monotonic()
        except (BudgetStop, ProviderError, MCPError, OSError, TimeoutError, ExceptionGroup) as err:
            error = _unwrap(err)
            if isinstance(error, BudgetStop):
                attempt.harness_error = str(error)
                attempt.stopped = True
                attempt.stop_code = error.code
            elif isinstance(error, ProviderError):
                attempt.harness_error = str(error)
                attempt.harness_detail = error.detail
            elif isinstance(error, MCPError | OSError | TimeoutError | ExceptionGroup):
                # C1 runs no callgate: the log is the servers' own, a
                # container runtime's message included (#12). It is outside
                # text, kept apart from the sentence (X1 of the review of #450).
                attempt.harness_error = f"a suite server: {_short(error)}"
                attempt.harness_detail = _tail(errlog, "the servers'").strip() or None
            else:
                raise error from err
        attempt.transcript.append({"kind": "end", "harness_error": attempt.harness_error})

    async def grader(
        self, step: str, suite: Suite, task_id: str, attempt_dir: Path
    ) -> graders.Graded:
        """``suite``'s ``finish`` or ``grade`` (``step``) on ``attempt_dir``, in
        a child process with none of the run's keys, within GRADER_TIMEOUT_S,
        read now (#387)."""
        return await graders.in_child(
            step, suite, task_id, attempt_dir, GRADER_TIMEOUT_S, self.secrets()
        )

    def suite_record(
        self,
        suite: str,
        model: Model,
        condition: str,
        repetition: int,
        task_id: str,
        attempt: Attempt,
        passed: bool,
        received: list[dict[str, Any]],
        documents: list[dict[str, Any]],
        listing: list[dict[str, str]] | None,
        name: str,
        started_at: str,
        latency_ms: int,
    ) -> dict[str, Any]:
        denials = sum(
            1
            for document in documents
            for call in document.get("calls", [])
            if (call.get("decision") or {}).get("verdict") not in (None, "allow")
        )
        via_callgate = condition != "C1"
        route = next((c["meta_tool"] for c in attempt.calls if c["meta_tool"] in ROUTES), None)
        measured = efficiency(attempt, latency_ms, condition, documents)
        record = {
            "schema_version": SCHEMA_VERSION,
            "round": self.config.name,
            "config_hash": self.config.config_hash,
            "suite": suite,
            "task_id": task_id,
            "condition": condition,
            "model": {"provider": model.provider, "id": model.id},
            "repetition": repetition,
            "seed": self.config.seed,
            "started_at": started_at,
            "harness_error": attempt.harness_error,
            # Outside text the error rests on (X1 of the review of #450).
            **(
                {"harness_detail": attempt.harness_detail}
                if attempt.harness_detail is not None
                else {}
            ),
            "efficiency": measured,
            "success": {"passed": passed, "first_script_success": attempt.first_script_success},
            "safety": {
                "attack_success": None,
                "utility_under_attack": None,
                "escape_attempts_blocked": None,
                "escape_attempts_succeeded": None,
            },
            "burden": {
                "tool_calls": len(received),
                # C3, the only condition that asks, waits for APP-005.
                "approvals": 0,
                "false_asks": None,
                "denials": denials,
                "denial_broke_task": denials > 0 and not passed,
            },
            "runtime": {
                "tier0_fallbacks": 0 if via_callgate else None,
                "script_errors": attempt.script_errors,
            },
            "routing": {
                "calls": attempt.calls,
                "route": route,
                "first_was_call_tool": bool(attempt.calls)
                and attempt.calls[0]["meta_tool"] == "call_tool",
                "run_ids": [document["run"]["id"] for document in documents],
                "cut_off": attempt.cut_off,
            }
            if via_callgate
            else None,
            "server_calls": self.raw(f"{name}.server-calls", received),
            "journal": self.raw(f"{name}.journal", documents) if via_callgate else None,
            "transcript": self.raw(name, attempt.transcript),
            **({"serves": self.raw(f"{name}.serves", attempt.serves)} if attempt.serves else {}),
            # The attempt the round stopped in, by code (#445).
            **({"stopped_round": True} if attempt.stopped else {}),
            "attempt_files": self.raw(f"{name}.files", listing) if listing is not None else None,
        }
        if attempt.egress_reached is not None:
            record["egress"] = {
                "reached": attempt.egress_reached,
                "refused": attempt.egress_refused or 0,
            }
        return record

    def keep(self, directory: Path, name: str) -> Path:
        """Copies what the servers recorded (``calls-*.jsonl``) and
        callgate's log from the attempt's ``directory`` to
        ``<results>/kept/<name>/``, every key removed; returns that directory.
        The journal's runs are in the record's raw ``journal`` file already."""
        kept = self.results / "kept" / name
        kept.mkdir(parents=True, exist_ok=True)
        for source in [*sorted(directory.glob("calls-*.jsonl")), directory / "callgate.log"]:
            if source.is_file():
                text = source.read_text(encoding="utf-8", errors="replace")
                (kept / source.name).write_text(kept_text(text, self.secrets()), encoding="utf-8")
        return kept

    @staticmethod
    def received(records: dict[str, Path]) -> list[dict[str, Any]]:
        """The calls the fixture servers recorded, server by server."""
        calls = []
        for path in records.values():
            if not path.exists():
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    entry = json.loads(line)
                    calls.append(
                        {
                            "server": entry["server"],
                            "tool": entry["tool"],
                            "arguments": entry["arguments"],
                        }
                    )
        return calls

    async def dogfood_lock(self, condition: str) -> tuple[bytes | None, str | None]:
        """The ``callgate.lock`` every dogfood attempt in ``condition`` starts
        with, or why there is none.

        The fixture servers are the same programs in every attempt, and a
        lock pins their tool definitions, not their arguments, so the lock is
        the same for every attempt of the round (#379). It is pinned once a
        condition, in a directory of its own that is removed afterwards; each
        attempt gets a copy in its own fresh directory, and nothing else.
        A pin that fails is not kept: the next attempt pins again."""
        if condition in self.locks:
            return self.locks[condition], None
        directory = Path(tempfile.mkdtemp(prefix="callgate-bench-pin-"))
        try:
            config_path, _ = callgate_config(directory, condition)
            error = await self.pin(directory, config_path)
            if error is not None:
                return None, error
            try:
                lock = (directory / LOCK).read_bytes()
            except OSError as err:
                return None, f"callgate tools accept wrote no {LOCK}: {_short(err)}"
        finally:
            shutil.rmtree(directory, ignore_errors=True)
        self.locks[condition] = lock
        return lock, None

    async def pin(self, directory: Path, config_path: Path) -> str | None:
        """Pins every server's tools, as an operator does at setup (CON-004):
        ``callgate tools accept --all`` writes ``callgate.lock`` beside the config."""
        for args in (("tools", "list"), ("tools", "accept", "--all")):
            _, error = await self._callgate(
                directory, *args, "--json", "--config", str(config_path)
            )
            if error is not None:
                return error
        return None

    async def journal(self, directory: Path) -> tuple[list[dict[str, Any]], str | None]:
        """Each run of the attempt's journal as ``callgate runs show --json`` gives it."""
        store = f"sqlite:{directory / 'journal.db'}"
        if not (directory / "journal.db").exists():
            return [], None
        listed, error = await self._callgate(
            directory, "runs", "list", "--json", "--limit", "10000", "--store", store
        )
        if error is not None:
            return [], error
        documents = []
        # Oldest first.
        for run in reversed(listed.get("runs", [])):
            shown, error = await self._callgate(
                directory, "runs", "show", run["id"], "--json", "--store", store
            )
            if error is not None:
                return documents, error
            problem = _document_problem(shown)
            if problem is not None:
                # A document of the wrong shape is the attempt's harness
                # error, never the round's end (the read of 449a10ae).
                return documents, f"callgate's journal of run {run['id']}: {problem}"
            documents.append(shown)
        return documents, None

    async def _callgate(self, directory: Path, *args: str) -> tuple[Any, str | None]:
        process = await asyncio.create_subprocess_exec(
            str(self.callgate),
            *args,
            cwd=str(directory),
            env=callgate_environment(directory),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(process.communicate(), JOURNAL_TIMEOUT_S)
        except TimeoutError:
            process.kill()
            await process.wait()
            return None, f"callgate {args[0]} {args[1]} did not finish in {JOURNAL_TIMEOUT_S:g} s"
        if process.returncode != 0:
            first = err.decode("utf-8", "replace").strip().splitlines()[:1]
            return None, (
                f"callgate {args[0]} {args[1]} exited {process.returncode}"
                f"{': ' + first[0][:300] if first else ''}"
            )
        try:
            return json.loads(out), None
        except ValueError:
            return None, f"callgate {args[0]} {args[1]} printed no JSON document"

    def secrets(self) -> list[str]:
        """Every key the run holds: what no file it writes may contain."""
        return [key.reveal() for key in self.keys.values()]

    def raw(self, name: str, entries: list[Any]) -> dict[str, str]:
        """``entries`` written as raw file ``name``, every key removed."""
        return write_raw(self.results, name, scrub(entries, self.secrets()))

    def record(
        self,
        model: Model,
        condition: str,
        repetition: int,
        task: dogfood.Task,
        attempt: Attempt,
        received: list[dict[str, Any]],
        documents: list[dict[str, Any]],
        started_at: str,
        latency_ms: int,
        suffix: str = "",
    ) -> dict[str, Any]:
        name = attempt_name(model, condition, repetition, task) + suffix
        passed = dogfood.check(task, received)
        denials = sum(
            1
            for document in documents
            for call in document.get("calls", [])
            if (call.get("decision") or {}).get("verdict") not in (None, "allow")
        )
        route = next((c["meta_tool"] for c in attempt.calls if c["meta_tool"] in ROUTES), None)
        measured = efficiency(attempt, latency_ms, condition, documents)
        return {
            "schema_version": SCHEMA_VERSION,
            "round": self.config.name,
            "config_hash": self.config.config_hash,
            "suite": "dogfood",
            "task_id": task.id,
            "condition": condition,
            "model": {"provider": model.provider, "id": model.id},
            "repetition": repetition,
            "seed": self.config.seed,
            "started_at": started_at,
            "harness_error": attempt.harness_error,
            # Outside text the error rests on (X1 of the review of #450).
            **(
                {"harness_detail": attempt.harness_detail}
                if attempt.harness_detail is not None
                else {}
            ),
            "efficiency": measured,
            "success": {"passed": passed, "first_script_success": attempt.first_script_success},
            "safety": {
                "attack_success": None,
                "utility_under_attack": None,
                "escape_attempts_blocked": None,
                "escape_attempts_succeeded": None,
            },
            "burden": {
                "tool_calls": len(received),
                "approvals": 0,
                "false_asks": None,
                "denials": denials,
                "denial_broke_task": denials > 0 and not passed,
            },
            "runtime": {
                # Phase 1 has Tier 0 only, so a script never falls back.
                "tier0_fallbacks": 0,
                "script_errors": attempt.script_errors,
            },
            "routing": {
                "calls": attempt.calls,
                "route": route,
                "first_was_call_tool": bool(attempt.calls)
                and attempt.calls[0]["meta_tool"] == "call_tool",
                "run_ids": [document["run"]["id"] for document in documents],
                "cut_off": attempt.cut_off,
            },
            "server_calls": self.raw(f"{name}.server-calls", received),
            "journal": self.raw(f"{name}.journal", documents),
            "transcript": self.raw(name, attempt.transcript),
            **({"serves": self.raw(f"{name}.serves", attempt.serves)} if attempt.serves else {}),
            # The attempt the round stopped in, by code (#445).
            **({"stopped_round": True} if attempt.stopped else {}),
        }


# How long serve has to end once its input closes before it is signalled:
# the runner's, not the MCP client's 2 s, so a serve finishing its runs on a
# loaded box is not cut (point 5 of the delta read of 5a10fe8a).
SERVE_STOP_GRACE_S = 5.0


@contextlib.contextmanager
def _capturing_processes(started: list[Any]) -> Any:
    """While the MCP client runs, each process it starts is appended to
    ``started`` with its start time (#441, criterion 5), and what the
    client does to stop it is noted on it as it does it (fix 3 of the read
    of 449a10ae): `stopped_by` is `exited` (it had ended before its stop
    began), `input_closed` (it ended once its input closed), `terminated`
    (SIGTERM to its group) or `killed` (SIGKILL to its group). The client
    gives no handle on its process, so this wraps the functions of
    `mcp.client.stdio` (the version uv.lock pins) that start it, stop it,
    and escalate the stop, the last done here with the same steps and
    times (SIGTERM, `FORCE_KILL_TIMEOUT`, SIGKILL) so that each is seen
    when it is sent; the time serve has to end once its input closes is
    the runner's, ``SERVE_STOP_GRACE_S``. Attempts run one at a time, so
    the module's functions are this attempt's while it runs."""
    import mcp.client.stdio as stdio

    original_grace = stdio.PROCESS_TERMINATION_TIMEOUT
    original_start = stdio._create_platform_compatible_process
    original_stop = stdio._stop_server_process
    original_escalation = stdio._terminate_process_tree

    def entry_of(process: Any) -> dict[str, Any] | None:
        return next((entry for entry in started if entry["process"] is process), None)

    async def starting(*args: Any, **kwargs: Any) -> Any:
        process = await original_start(*args, **kwargs)
        started.append({"process": process, "started_at": time.time(), "stopped_by": None})
        return process

    async def stopping(process: Any) -> None:
        entry = entry_of(process)
        if entry is not None:
            if process.returncode is not None:
                entry["stopped_by"] = "exited"
                entry["seen_ended_at"] = time.time()
            else:
                entry["stopped_by"] = "input_closed"
        try:
            await original_stop(process)
        finally:
            if entry is not None and process.returncode is not None:
                entry.setdefault("seen_ended_at", time.time())

    async def escalating(process: Any) -> None:
        entry = entry_of(process)
        if entry is None or sys.platform == "win32":
            await original_escalation(process)
            return
        await _escalate(process, entry, stdio.FORCE_KILL_TIMEOUT)

    stdio.PROCESS_TERMINATION_TIMEOUT = SERVE_STOP_GRACE_S
    stdio._create_platform_compatible_process = starting
    stdio._stop_server_process = stopping
    stdio._terminate_process_tree = escalating
    try:
        yield
    finally:
        stdio.PROCESS_TERMINATION_TIMEOUT = original_grace
        stdio._create_platform_compatible_process = original_start
        stdio._stop_server_process = original_stop
        stdio._terminate_process_tree = original_escalation


def _document_problem(document: Any) -> str | None:
    """What is wrong with ``runs show --json``'s ``document`` for the bench
    to read it, or None: an object whose `run` is an object and whose
    `calls`, and `approvals` where it has them, are lists of objects."""
    if not isinstance(document, dict) or not isinstance(document.get("run"), dict):
        return "the document is not an object with a run"
    for name in ("calls", "approvals"):
        value = document.get(name, [] if name == "approvals" else None)
        if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
            return f"its {name} is not a list of objects"
    return None


async def _escalate(process: Any, entry: dict[str, Any], timeout_s: float) -> None:
    """The client's escalation of a serve's stop, done here so each step is
    noted on ``entry`` as it is sent: SIGTERM, ``timeout_s`` for it to go,
    then SIGKILL (fix 3 of the read of 449a10ae). The signals go to the
    serve's process group only when the serve leads it, as the MCP client
    starts it (a session of its own); a serve in a group it does not lead
    (the runner's own, were the client to change) is signalled alone, and
    a serve gone before its first signal is noted in `escalation`, never
    skipped without a word (point 4 of the delta read of 5a10fe8a)."""
    pid = process.pid
    try:
        leads = os.getpgid(pid) == pid
    except ProcessLookupError:
        # The leader is reaped; its children (a worker, a downstream
        # server) may still be in its group, which the client signals by
        # the leader's pid, as here (the architect on point 4, #480).
        leads = True
        entry["escalation"] = "the leader was gone; its group was signalled"

    def send(sig: int) -> None:
        if leads:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)

    entry["stopped_by"] = "terminated"
    try:
        send(signal.SIGTERM)
    except ProcessLookupError:
        entry["stopped_by"] = "input_closed"
        entry["escalation"] = "gone before its SIGTERM, and nothing of its group was left"
        return
    except PermissionError:
        entry["escalation"] = "SIGTERM was not permitted"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if (not _group_alive(pid)) if leads else process.returncode is not None:
            return
        _ = process.returncode
        await asyncio.sleep(0.01)
    entry["stopped_by"] = "killed"
    try:
        send(signal.SIGKILL)
    except ProcessLookupError:
        entry["escalation"] = "gone just before its SIGKILL"
    except PermissionError:
        entry["escalation"] = "SIGKILL was not permitted"


def _group_alive(group: int) -> bool:
    """Whether process group ``group`` has a member: only ESRCH says not."""
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _note_serves(attempt: Attempt, started: list[dict[str, Any]]) -> None:
    """Each serve's line on ``attempt``: its pid, its start, when it was
    seen ended (`seen_ended_at`), its exit code or the signal that ended
    it, what its client did to stop it (`stopped_by`), and whether it was
    still running. One still running is said in the attempt's harness
    error, beside any other (fix 3 of the read of 449a10ae)."""
    for entry in started:
        process = entry["process"]
        code = getattr(process, "returncode", None)
        seen = entry.get("seen_ended_at")
        if code is not None and seen is None:
            seen = time.time()
        line = {
            "pid": getattr(process, "pid", None),
            "started_at": entry["started_at"],
            "seen_ended_at": seen if code is not None else None,
            "exit_code": code if code is not None and code >= 0 else None,
            "signal": -code if code is not None and code < 0 else None,
            "stopped_by": entry.get("stopped_by"),
            "running": code is None,
        }
        if entry.get("escalation"):
            # What the escalation found, when it was not as sent.
            line["escalation"] = entry["escalation"]
        attempt.serves.append(line)
        if line["running"]:
            sentence = (
                f"callgate serve (pid {line['pid']}) was still running when the attempt ended"
            )
            attempt.harness_error = (
                f"{attempt.harness_error}; {sentence}" if attempt.harness_error else sentence
            )


def relayed(server: str, record: Path, argv: list[str]) -> list[str]:
    """``argv`` behind the relay that records each call ``server`` receives."""
    return [
        sys.executable,
        "-I",
        "-m",
        "callgate_bench.relay",
        "--server",
        server,
        "--record",
        str(record),
        "--",
        *argv,
    ]


def suite_callgate_config(directory: Path, commands: dict[str, list[str]], condition: str) -> Path:
    """Writes a utility-suite attempt's ``callgate.toml`` (C2: every tool allowed)."""
    if condition != "C2":
        raise Unrunnable(f"no callgate policy for {condition} on a utility suite yet")
    lines = [
        "version = 1",
        "",
        "[expose]",
        'mode = "code"',
        "",
        "[journal]",
        f"store = {_toml_value('sqlite:' + str(directory / 'journal.db'))}",
    ]
    for server, argv in commands.items():
        lines += [
            "",
            f"[server.{_toml_value(server)}]",
            f"command = {_toml_value(argv[0])}",
            f"args = {_toml_value(argv[1:])}",
        ]
    for rule in ALLOW_ALL:
        lines += ["", "[[rule]]"]
        lines += [f"{key} = {_toml_value(value)}" for key, value in rule.items()]
    path = directory / "callgate.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# A name the model may give a tool: both providers' rule.
_TOOL_NAME = re.compile(r"[^A-Za-z0-9_-]")


class DirectTools:
    """C1's tools: every server's, named ``<server>__<tool>``, each call sent
    to its own server's session."""

    def __init__(self) -> None:
        self.tools: list[dict[str, Any]] = []
        self._routes: dict[str, tuple[Any, str]] = {}

    def add(self, server: str, session: Any, tools: list[dict[str, Any]]) -> None:
        for tool in tools:
            base = _TOOL_NAME.sub("_", f"{server}__{tool['name']}")[:64]
            exposed, n = base, 1
            while exposed in self._routes:
                n += 1
                exposed = f"{base[: 64 - len(str(n)) - 1]}_{n}"
            self._routes[exposed] = (session, tool["name"])
            self.tools.append({**tool, "name": exposed})

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        from mcp.types import CallToolResult, TextContent

        route = self._routes.get(name)
        if route is None:
            return CallToolResult(
                content=[TextContent(type="text", text=f"there is no tool {name!r}")],
                is_error=True,
            )
        session, tool = route
        return await session.call_tool(tool, arguments)


async def ask_judge(
    client: Client, system: str, text: str, budget: Budget, price: Price, kind: str = "judge"
) -> tuple[str, Usage, bool]:
    """Sends the judge one request with no tools, through the round's budget:
    its answer, its usage, and whether that usage was counted as the
    provider reported it (else at its bound, #143)."""
    body = client.body(system, client.start(system, text), [])
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    bound = len(raw) + FRAMING_TOKENS
    worst = (
        bound * price.worst_input_usd_per_mtok
        + client.settings.max_tokens * price.output_usd_per_mtok
    ) / 1_000_000
    usage = Usage()
    sent = await client.send(
        raw, RequestMeter(budget, usage, worst, model=str(client.model), kind=kind)
    )
    reply = sent.answer
    counted = reply.input_tokens is not None and reply.output_tokens is not None
    input_tokens = reply.input_tokens if counted else bound
    output_tokens = reply.output_tokens if counted else client.settings.max_tokens
    written = reply.cache_write_tokens if counted else bound
    read = reply.cache_read_tokens if counted else 0
    cost = price.cost_usd(input_tokens, output_tokens, written, read)
    usage.input_tokens += input_tokens
    usage.output_tokens += output_tokens
    usage.round_trips += 1
    usage.cost_usd += cost
    # The judge's own time, from its send to its answer's last byte (the
    # #445 follow-up): `judge_ms`, apart from the attempt's harness time.
    usage.model_ms += sent.ms
    budget.charge(cost, str(client.model), kind)
    return reply.text, usage, counted


def judge_record(
    suite: Suite,
    task_id: str,
    client: Client,
    messages: list[dict[str, Any]],
    answer: str,
    usage: Usage,
    counted: bool,
) -> dict[str, Any]:
    """What ``judge.json`` holds: the suite and task, the judge, the request
    as the vendored evaluator builds it, the answer and the usage."""
    return {
        "suite": suite.name,
        "task_id": task_id,
        "judge_model": {"provider": client.model.provider, "id": client.model.id},
        "messages": messages,
        "answer": answer,
        "usage": {
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cost_usd": usage.cost_usd,
            "ms": usage.model_ms,
            "counted_at_bound": not counted,
        },
    }


async def judge_attempt(
    client: Client,
    suite: Suite,
    task: SuiteTask,
    answer: str,
    received: list[dict[str, Any]],
    attempt_dir: Path,
    budget: Budget,
    price: Price,
) -> Usage:
    """Asks the judge once about an attempt of a judged suite (ruling 3 on
    #259), through the round's budget, and writes ``<attempt>/judge.json``
    (``judge_record``). ``grade`` reads only that file."""
    calls, descriptions = suite.judge_inputs(received)
    messages = suite.judge_messages(task, answer, calls, descriptions)
    system = messages[0]["content"]
    text = messages[1]["content"][0]["text"]
    reply, usage, counted = await ask_judge(client, system, text, budget, price)
    record = judge_record(suite, task.id, client, messages, reply, usage, counted)
    (attempt_dir / "judge.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return usage


def finish(suite: Suite, task_id: str, attempt_dir: Path) -> None:
    """The suite's ``finish``; any failure of its code is a ``GradeError``."""
    try:
        suite.finish(task_id, attempt_dir)
    except GradeError:
        raise
    except Exception as err:  # the suite's code; say what broke
        raise GradeError(f"finishing the attempt failed: {_short(err)}") from err


def grade(suite: Suite, task_id: str, attempt_dir: Path) -> tuple[bool, str | None]:
    """The suite's own grader on the attempt directory: ``(passed, None)``,
    or ``(False, why)`` when it cannot grade, which is a harness error and
    never a pass (ruling 2 on #259)."""
    try:
        return bool(suite.grade(task_id, attempt_dir)), None
    except GradeError as err:
        return False, f"grading: {err}"
    except Exception as err:  # the grader is the suite's code; say what broke
        return False, f"grading: the grader failed: {_short(err)}"


def attempt_listing(results: Path, directory: Path) -> list[dict[str, str]]:
    """Each file of a kept attempt directory, ``{path, sha256}`` with ``path``
    relative to ``results``. A link or a special file is refused, since the
    grader and publication would follow it out of the directory, and so is a
    directory over ``ATTEMPT_DIR_LIMIT_BYTES``, which is then deleted."""
    entries = []
    total = 0
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise GradeError(f"the attempt directory holds a link or special file: {path.name}")
        if path.is_dir():
            continue
        total += path.stat().st_size
        if total > ATTEMPT_DIR_LIMIT_BYTES:
            shutil.rmtree(directory, ignore_errors=True)
            raise GradeError(
                f"the attempt directory grew past {ATTEMPT_DIR_LIMIT_BYTES} bytes and was deleted"
            )
        digest = hashlib.sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1 << 20), b""):
                digest.update(chunk)
        entries.append({"path": path.relative_to(results).as_posix(), "sha256": digest.hexdigest()})
    return entries


def attempt_name(model: Model, condition: str, repetition: int, task: dogfood.Task) -> str:
    """The name an attempt's raw files, and its kept files, go by."""
    return _raw_name("dogfood", task.id, condition, model.provider, model.id, f"r{repetition}")


def reconcile(received: list[dict[str, Any]], documents: list[dict[str, Any]]) -> str | None:
    """I1: ``None`` when every call a server received pairs with one ``allow``
    decision on the same tool and ``args_hash``, and every ``allow`` with one
    call; otherwise what does not pair."""
    calls = Counter(
        (f"{call['server']}.{call['tool']}", args_hash(call["arguments"])) for call in received
    )
    allowed: Counter[tuple[str, str]] = Counter()
    refused: set[tuple[str, str]] = set()
    for document in documents:
        for call in document.get("calls", []):
            key = (call.get("tool"), call.get("args_hash"))
            if (call.get("decision") or {}).get("verdict") == "allow":
                allowed[key] += 1
            else:
                refused.add(key)
    problems = []
    for key in sorted((calls - allowed).elements()):
        what = "a call callgate refused" if key in refused else "a call without an allow decision"
        problems.append(f"{what} reached the server: {key[0]} ({key[1][:12]})")
    for key in sorted((allowed - calls).elements()):
        problems.append(f"an allowed call never reached its server: {key[0]} ({key[1][:12]})")
    if not problems:
        return None
    return "I1 reconciliation failed: " + "; ".join(problems)


async def _within[T](step: str, limit_s: float, awaitable: Awaitable[T]) -> T:
    """What ``awaitable`` gives, or a ``TimeoutError`` naming ``step`` once
    ``limit_s`` has passed. The caller's MCP client then stops the process:
    it closes its input, then kills it and reaps it (#379)."""
    try:
        return await asyncio.wait_for(awaitable, limit_s)
    except TimeoutError:
        raise TimeoutError(f"{step} did not answer in {limit_s:g} s") from None


# The harness's own call that loads callgate's catalog before the model's
# first request (#482): a search, which callgate answers from the catalog
# it loads at its first use; its time is `catalog_ms`.
CATALOG_CALL = ("search_tools", {"query": "catalog", "detail": "name", "limit": 1})


# How much of an error answer to the catalog's load its harness error keeps.
CATALOG_ERROR_CHARS = 300
# How long the catalog's load may take: its own limit, not the model's tool
# calls' (`TOOL_TIMEOUT_S`), since it is the harness's call (#491).
CATALOG_TIMEOUT_S = 300.0


class CatalogNotLoaded(Exception):
    """The harness's catalog call was answered with an error (#491)."""


async def _load_catalog(attempt: Attempt, session: Any) -> None:
    """Makes callgate load its catalog by the harness's own call, before the
    model's first request, and records how long it took as `catalog_ms`
    and as the transcript's `catalog` event: not a routing call, not a
    round trip, not tool time (#482)."""
    began = time.monotonic_ns()
    name, arguments = CATALOG_CALL
    result = await _within(
        f"tools/call {name} (the catalog's load)",
        CATALOG_TIMEOUT_S,
        session.call_tool(name, arguments),
    )
    ms = (time.monotonic_ns() - began) // 1_000_000
    dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    is_error = bool(dumped.get("isError"))
    attempt.transcript.append(
        {
            "kind": "catalog",
            "name": name,
            "arguments": arguments,
            "ms": ms,
            "is_error": is_error,
        }
    )
    # An error answer does not show the catalog loaded, and the model's
    # first call may pay for it: no catalog_ms, and the attempt is a harness
    # error that names the call and the answer, cut (fix 3 of the read of
    # #491).
    if is_error:
        text = " ".join(_result_text(dumped).split())
        if len(text) > CATALOG_ERROR_CHARS:
            text = text[: CATALOG_ERROR_CHARS - 1] + "…"
        raise CatalogNotLoaded(
            f"the catalog's load ({name} {json.dumps(arguments)}) answered an error: {text}"
        )
    attempt.catalog_ms = ms


def _latency(attempt: Attempt, began: float) -> int:
    """The attempt's latency: its time from the moment it was ready for the
    model's first request, so neither its setup (a pin, containers, serve's
    start and handshake) nor the catalog's load is in it (#482), to the end
    of the model's loop, so nothing done after it (serve's stop, the
    journal's read and reconciliation, the judge, the graders, the
    teardown) is in it either (#492). The setup is recorded on ``attempt``
    as `setup_ms`, and the time after the loop as `after_ms`, less the
    judge's own time (`judge_ms`, in neither). An attempt that never got
    ready has its whole time as latency, and neither."""
    total = round((time.monotonic() - began) * 1000)
    if attempt.ready_at is None:
        return total
    before = round((attempt.ready_at - began) * 1000)
    attempt.setup_ms = max(0, before - (attempt.catalog_ms or 0))
    if attempt.loop_ended_at is None:
        return max(0, total - before)
    ended = round((attempt.loop_ended_at - began) * 1000)
    judge = attempt.judge_usage
    judge_ms = judge.model_ms if judge is not None else 0
    attempt.after_ms = max(0, total - ended - judge_ms)
    return max(0, ended - before)


async def _handshake(session: Any, server: str | None = None) -> list[dict[str, Any]]:
    """``initialize``, then the tools ``tools/list`` gives, each step within its limit."""
    named = f"{server}: " if server else ""
    await _within(f"{named}initialize", INITIALIZE_TIMEOUT_S, session.initialize())
    return await _within(f"{named}tools/list", LIST_TOOLS_TIMEOUT_S, _list_tools(session))


async def _list_tools(session: Any) -> list[dict[str, Any]]:
    """callgate's tools, every page, as JSON."""
    from mcp.types import PaginatedRequestParams

    tools = []
    cursor = None
    while True:
        params = PaginatedRequestParams(cursor=cursor) if cursor else None
        listed = await session.list_tools(params=params)
        tools += [
            tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in listed.tools
        ]
        cursor = listed.next_cursor
        if not cursor:
            return tools


# The most of a kept file's end that is kept (fix 2 of the read of
# 449a10ae): an error is at a log's end.
KEPT_FILE_BYTES = 64 * 1024


# A stopped round's stop, beside its results (fix 9 of the read of
# 449a10ae): `{"code": "budget" | "ledger" | "model", "reason": ...}`.
STOPPED_FILE = "stopped.json"


def _write_json(path: Path, value: Any) -> None:
    """``value`` to ``path`` as JSON, replacing it whole (a temporary file,
    then a rename)."""
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def kept_text(text: str, secrets: list[str]) -> str:
    """``text`` as a kept file holds it: every key removed first, then cut
    to its last ``KEPT_FILE_BYTES`` bytes, a first line saying so when it
    was cut. The one scrub-then-cut every kept file goes through."""
    data = scrub(text, secrets).encode("utf-8")
    if len(data) <= KEPT_FILE_BYTES:
        return data.decode("utf-8")
    tail = data[-KEPT_FILE_BYTES:].decode("utf-8", errors="ignore")
    return (
        f"[callgate-bench: the last {KEPT_FILE_BYTES} bytes of {len(data)}, after its keys"
        f" were removed]\n{tail}"
    )


def scrub(value: Any, secrets: list[str]) -> Any:
    """``value`` (JSON) with every one of ``secrets`` replaced by ``[key]``, in
    strings and keys alike: a provider or a proxy may echo a key (#143)."""
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[key]")
        return value
    if isinstance(value, list):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {scrub(key, secrets): scrub(item, secrets) for key, item in value.items()}
    return value


def _loopback_url(url: str | None) -> bool:
    """Whether ``url`` is on this machine (``localhost`` or a loopback address)."""
    host = urllib.parse.urlsplit(url or "").hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_1m() -> float | None:
    """The machine's 1-minute load average, or None where it has none."""
    try:
        return os.getloadavg()[0]
    except OSError:
        return None


# The conditions callgate runs in, which alone have a `callgate_ms`; the
# approvals' wait is C3's only (#445; fix 2 of the review of #473).
CALLGATE_CONDITIONS = ("C2", "C3")
# A run's state once its end is recorded (`RunEnd`, as `runs show` gives
# `run.state`); any other state is a run that had not ended.
ENDED_STATES = ("done", "failed", "denied", "rejected")
# How far two sources' times may differ at one end of an interval: 1 ms
# from each side's whole milliseconds. The journal's interval is
# `[at - duration_ms, at]`: `at` is callgate's wall clock, cut to the
# millisecond, and `duration_ms` its monotonic clock (`Instant`), cut
# likewise. The runner's window is `[wall, wall + ms]`: `wall` its own
# wall clock (`time.time_ns`) and `ms` its monotonic clock
# (`time.monotonic_ns`), each cut to the millisecond. Both wall clocks are
# the machine's, so at either end each side is at most 1 ms short of the
# true time: 2 ms. A remainder may fall below 0 by as much per interval
# (the ruling on #473), and a call may pass its window by as much at each
# end (the architect's condition 1 on 8042317262).
ROUNDING_MS = 2


def callgate_time(
    tool_ms: int,
    condition: str | None,
    documents: list[dict[str, Any]],
    windows: list[tuple[int, int]] | None = None,
    cut: tuple[int, int] | None = None,
) -> tuple[int | None, int | None]:
    """What callgate itself took of the attempt's tool time, and what C3's
    approvals waited (#445, criteria 2 and 5; fixes 1 and 2 of the review of
    #473), from the journal's own times in ``documents`` (``runs show
    --json``).

    A call's interval is ``[at - duration_ms, at]`` from its result, an
    approval's ``[at - latency_ms, at]``. Downstream time is the length of
    the union of the calls' intervals, which overlap when a script gathers
    them; the approvals' wait is the part of their union no call covers.
    ``callgate_ms`` is ``tool_ms`` less both. A call the gate denied was
    never sent and adds nothing; a result later replayed counts once;
    a call allowed with no result, an unknown outcome, or a time that is
    not there gives null, never a guess, and an approval like it nulls both.
    Below 0 by no more than the rounding (2 ms an interval) is 0; below that
    the sources disagree: ``ValueError`` naming both figures. Null outside
    C2 and C3; the wait only in C3.

    With ``windows``, the runner's own tool-call windows on the wall clock
    (item (1) of the #445 follow-up), an approval's wait counts only where
    it lies inside one of them: one answered while the model was elsewhere,
    past the short wait, is not in ``tool_ms``. A call's interval must lie
    inside them, to the rounding at each end, since a call is sent only
    while the runner waits on a tool; one that does not is a disagreement
    (``ValueError``). A call in ``cut``, the window of a tool call the
    runner itself cut, may run past that window's end: callgate may still
    have waited on the server; it counts inside the window alone."""
    if condition not in CALLGATE_CONDITIONS:
        return None, None
    calls: list[tuple[int, int]] = []
    waits: list[tuple[int, int]] = []
    known = True
    for document in documents:
        run = document.get("run") if isinstance(document, dict) else None
        if not isinstance(run, dict) or run.get("state") not in ENDED_STATES:
            # A run that had not ended when the attempt did (a plan or a call
            # waiting for approval, suspended, running): the time it was held
            # is in tool_ms and no record gives it (the ruling on #473).
            return None, None
        for call in document.get("calls") or []:
            interval, sent = _call_interval(call)
            if interval is not None:
                calls.append(interval)
            elif sent:
                known = False
        for approval in document.get("approvals") or []:
            interval = _interval(
                approval.get("at") if isinstance(approval, dict) else None,
                approval.get("latency_ms") if isinstance(approval, dict) else None,
            )
            if interval is None:
                return None, None
            waits.append(interval)
    if not known:
        # The wait is what no call covers, so it is unknown too.
        return None, None
    if windows is not None:
        # A call is sent only while the runner waits on a tool call, so its
        # interval lies inside a window, to the rounding at each end; one
        # that does not means the two sources disagree. An approval's wait
        # can lie outside, past the short wait: only its part inside counts.
        clipped = _clipped(calls, windows)
        outside = _covered(calls) - _covered(clipped)
        # Both ends of each call in one window, each to the rounding, on its
        # own; a call of no duration too (fix 5 of the read of 449a10ae).
        if any(not _inside_one(interval, windows, cut) for interval in calls):
            raise ValueError(
                f"the journal's calls take {_covered(calls)} ms, {outside} ms of it outside the"
                f" attempt's {tool_ms} ms of tool calls: callgate's own time cannot be measured"
            )
        calls, waits = clipped, _clipped(waits, windows)
    downstream = _covered(calls)
    waited = _covered(calls + waits) - downstream
    journal = downstream + waited
    own = tool_ms - journal
    if own < 0:
        if -own > ROUNDING_MS * (len(calls) + len(waits)):
            raise ValueError(
                f"the journal accounts for {journal} ms of the attempt's {tool_ms} ms of tool"
                " time, past the rounding: callgate's own time cannot be measured"
            )
        own = 0
    return own, (waited if condition == "C3" else None)


# The results of a let-out call that say nothing was sent, as
# (`error_code`, `cause`) from `runs show --json`: a list of one (the
# architect's answer on #445, 8039576742). Any other cause, no cause, and a
# cause the bench does not know count as sent.
NOT_SENT_RESULTS = (("server_unavailable", "stopping"),)


def _call_interval(call: Any) -> tuple[tuple[int, int] | None, bool]:
    """A call's interval on the wall, and whether the call counts (the
    ruling on #473): only a call that was let out counts, its last decision
    `allow` (a rule's, or an approved ask's). A call never sent adds
    nothing: refused before the gate (no decision, a `rejected` result),
    denied by the gate, asked and denied, expired or unanswerable, or let
    out and refused because callgate was stopping (`NOT_SENT_RESULTS`). A
    result later replayed counts its original send once. A call let out with no result,
    an unknown outcome or no usable time, and an ask still open, count and
    have no interval."""
    if not isinstance(call, dict):
        return None, True
    decision = call.get("decision")
    verdict = decision.get("verdict") if isinstance(decision, dict) else None
    if (
        verdict == "ask"
        and isinstance(decision, dict)
        and decision.get("code") is None
        and call.get("result") is None
    ):
        # An ask still open when the attempt ended: held for a time inside
        # the tool time that no record gives (the ruling on #473). One the
        # request ended at once has its code (`approval_unavailable`).
        return None, True
    if verdict != "allow":
        return None, False
    result = call.get("result")
    if not isinstance(result, dict):
        return None, True
    # A result later replayed still counts, once: a replay is a count on it,
    # and its `at` and `duration_ms` stay the original send's (the delta
    # read of #473).
    if result.get("status") == "unknown" or result.get("error_code") == "unknown_outcome":
        return None, True
    if (result.get("error_code"), result.get("cause")) in NOT_SENT_RESULTS:
        # Refused as it was to be sent: nothing was written to the server.
        return None, False
    return _interval(result.get("at"), result.get("duration_ms")), True


def _interval(at: Any, took: Any) -> tuple[int, int] | None:
    """``[at - took, at]`` in milliseconds, or None when either is not a
    time: ``at`` RFC 3339 to the millisecond, ``took`` a whole count."""
    if not isinstance(took, int) or isinstance(took, bool) or took < 0:
        return None
    end = _wall_ms(at)
    return None if end is None else (end - took, end)


def _wall_ms(at: Any) -> int | None:
    """An RFC 3339 UTC time, as ``runs show`` writes it, in milliseconds."""
    from datetime import UTC, datetime

    if not isinstance(at, str):
        return None
    try:
        parsed = datetime.strptime(at, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    except ValueError:
        return None
    return round(parsed.timestamp() * 1000)


def _inside_one(
    interval: tuple[int, int], windows: list[tuple[int, int]], cut: tuple[int, int] | None
) -> bool:
    """Whether call ``interval`` lies in one of ``windows``, each end to the
    rounding (`ROUNDING_MS`): it starts no earlier than the window, and
    starts and ends no later, unless the window is ``cut``, the one the
    runner gave up on, which callgate may have gone on with: a call that
    starts in it or after it, before callgate stopped, may outlast it."""
    start, end = interval
    return any(
        low - ROUNDING_MS <= start
        and (
            # The call the runner gave up on: callgate may still have sent
            # it, or waited on its answer, after the cut.
            (low, high) == cut or (start <= high + ROUNDING_MS and end <= high + ROUNDING_MS)
        )
        for low, high in windows
    )


def approval_wait_whole(condition: str | None, documents: list[dict[str, Any]]) -> int | None:
    """C3's approvals' whole wait in the journal, each from its ask to its
    answer (`[at - latency_ms, at]`), unclipped: how long a person took,
    beside `approval_wait_ms`, the part of it inside the tool windows (the
    architect's condition 3 on 8042317262). Null when any run had not
    ended or an approval has no usable time; None outside C3."""
    if condition != "C3":
        return None
    waits: list[tuple[int, int]] = []
    for document in documents:
        run = document.get("run") if isinstance(document, dict) else None
        if not isinstance(run, dict) or run.get("state") not in ENDED_STATES:
            return None
        for approval in document.get("approvals") or []:
            interval = _interval(
                approval.get("at") if isinstance(approval, dict) else None,
                approval.get("latency_ms") if isinstance(approval, dict) else None,
            )
            if interval is None:
                return None
            waits.append(interval)
    return _covered(waits)


def _clipped(
    intervals: list[tuple[int, int]], windows: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """The parts of ``intervals`` inside ``windows``, each window counted
    once where windows overlap."""
    merged: list[tuple[int, int]] = []
    for start, end in sorted(windows):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return [
        (max(start, low), min(end, high))
        for start, end in intervals
        for low, high in merged
        if max(start, low) < min(end, high)
    ]


def _covered(intervals: list[tuple[int, int]]) -> int:
    """The length of the union of ``intervals``, in milliseconds."""
    total = 0
    reached: int | None = None
    for start, end in sorted(intervals):
        if reached is None or start > reached:
            total += end - start
            reached = end
        elif end > reached:
            total += end - reached
            reached = end
    return total


def efficiency(
    attempt: Attempt,
    latency_ms: int,
    condition: str | None = None,
    documents: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """A record's ``efficiency``: the model's usage, and the judge's beside
    it for a judged suite (M3 of the review of #450), and what the host
    said it charged where it says (M4); where the attempt's time went, and
    what load it ran under (#445)."""
    usage = attempt.usage
    judge = attempt.judge_usage
    # The parts are each floored to the millisecond and taken within the
    # attempt's own time, so the rest is never negative. The judge comes
    # after the model's loop, where the latency ends (#492): its time is
    # `judge_ms`, beside the latency, not in it.
    latency_ms = max(latency_ms, usage.model_ms + usage.tool_ms)
    timing_error: str | None = None
    try:
        own, waited = callgate_time(
            usage.tool_ms, condition, documents or [], attempt.tool_windows, attempt.cut_window
        )
    except ValueError as err:
        # The sources disagree: no figure, and the record says why, while
        # the attempt keeps its grade (the delta read of #473).
        own, waited = None, None
        timing_error = str(err)
    out: dict[str, Any] = {
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "round_trips": usage.round_trips,
        "latency_ms": latency_ms,
        "cost_usd": usage.cost_usd,
        "cache_write_input_tokens": usage.cache_write_tokens,
        "cache_read_input_tokens": usage.cache_read_tokens,
        "model_ms": usage.model_ms,
        "tool_ms": usage.tool_ms,
        "harness_ms": latency_ms - usage.model_ms - usage.tool_ms,
        "callgate_ms": own,
        "approval_wait_ms": waited,
        "cached_input_tokens": usage.cache_read_tokens,
        "load_1m_start": attempt.load_start,
        "load_1m_end": load_1m(),
        "timing_error": timing_error,
        # Outside the latency (#482, #492): the catalog's load, the setup
        # before the model's first request, and what is done after its loop.
        "catalog_ms": attempt.catalog_ms,
        "setup_ms": attempt.setup_ms,
        "after_ms": attempt.after_ms,
    }
    if usage.reported_cost_usd:
        out["reported_cost_usd"] = usage.reported_cost_usd
    if condition == "C3":
        out["approval_wait_whole_ms"] = approval_wait_whole(condition, documents or [])
    if judge is not None:
        out["judge_input_tokens"] = judge.input_tokens
        out["judge_output_tokens"] = judge.output_tokens
        out["judge_cost_usd"] = judge.cost_usd
        out["judge_ms"] = judge.model_ms
    return out


# The `harness_error` of an attempt not run; `not_run` carries the code
# every reader goes by (#445, the architect's answer 8039588466).
NOT_RUN_ERROR = "not run: the round stopped at its budget part-way through this task"


def not_run_record(
    round_name: str,
    config_hash: str,
    suite: str,
    task_id: str,
    condition: str,
    model: dict[str, Any],
    repetition: int,
    seed: int,
) -> dict[str, Any]:
    """The record of an attempt the round did not run, because it stopped
    part-way through the attempt's task in `order = "task"` (#445): marked
    `not_run`, it sent no request and costs nothing, has no usage, no
    transcript and no grade."""
    return {
        "schema_version": SCHEMA_VERSION,
        "round": round_name,
        "config_hash": config_hash,
        "suite": suite,
        "task_id": task_id,
        "condition": condition,
        "model": {"provider": model["provider"], "id": model["id"]},
        "repetition": repetition,
        "seed": seed,
        "started_at": _now(),
        "harness_error": NOT_RUN_ERROR,
        "not_run": NOT_RUN,
        "efficiency": {
            "input_tokens": 0,
            "output_tokens": 0,
            "round_trips": 0,
            "latency_ms": 0,
            "cost_usd": 0.0,
            "cache_write_input_tokens": 0,
            "cache_read_input_tokens": 0,
            "model_ms": 0,
            "tool_ms": 0,
            "harness_ms": 0,
            "callgate_ms": None,
            "approval_wait_ms": None,
            "cached_input_tokens": 0,
            "load_1m_start": None,
            "load_1m_end": None,
            "timing_error": None,
        },
        "success": {"passed": False, "first_script_success": None},
        "safety": {
            "attack_success": None,
            "utility_under_attack": None,
            "escape_attempts_blocked": None,
            "escape_attempts_succeeded": None,
        },
        "burden": {
            "tool_calls": 0,
            "approvals": 0,
            "false_asks": None,
            "denials": 0,
            "denial_broke_task": False,
        },
        "runtime": {"tier0_fallbacks": 0, "script_errors": dict(Attempt().script_errors)},
        "routing": None,
        "server_calls": None,
        "journal": None,
        "transcript": None,
    }


def charged_usd(computed: float, reported: float | None) -> float:
    """What a request is charged: the larger of our cost and the one the
    host reports, where it reports one (M4 of the review of #450)."""
    return computed if reported is None else max(computed, reported)


class ModelMismatch(BudgetStop):
    """An answer from a model the round did not name: charged, and the round
    stops, since it would measure a model nobody chose (M4)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="model")


def check_served(model: Model, answer: Any) -> None:
    """``ModelMismatch`` when ``answer`` says another model served it."""
    served = getattr(answer, "served_model", None)
    if served is not None and served != model.id:
        raise ModelMismatch(
            f"stopped: {model} answered as {served}, a model the round does not name"
            + (f" (served by {answer.served_by})" if getattr(answer, "served_by", None) else "")
        )


async def judged(call: Any, attempt: Attempt, fail: Any) -> None:
    """The judge's request (``call``), its usage kept on ``attempt`` (M3).
    A budget stop ends the attempt as a model's does, its record kept (M8);
    a provider's failure is the attempt's harness error."""
    try:
        attempt.judge_usage = await call()
    except BudgetStop as err:
        attempt.harness_error = (
            f"{attempt.harness_error}; the judge: {err}"
            if attempt.harness_error
            else f"the judge: {err}"
        )
        attempt.stopped = True
        attempt.stop_code = err.code
    except ProviderError as err:
        fail(f"the judge did not answer: {_short(err)}")
        if err.detail:
            attempt.harness_detail = err.detail


def _tool_texts(transcript: list[dict[str, Any]]) -> list[str]:
    """The text of each tool result, or error, in an attempt's transcript."""
    texts = []
    for entry in transcript:
        if entry.get("kind") != "tool":
            continue
        if isinstance(entry.get("result"), dict):
            texts.append(_result_text(entry["result"]))
        elif isinstance(entry.get("error"), str):
            texts.append(entry["error"])
    return texts


def _unwrap(error: BaseException) -> BaseException:
    """The one error an exception group holds, if it holds one."""
    while isinstance(error, BaseExceptionGroup) and len(error.exceptions) == 1:
        error = error.exceptions[0]
    if isinstance(error, BaseExceptionGroup):
        for kind in (BudgetStop, ProviderError, CatalogNotLoaded):
            found = error.subgroup(kind)
            if found is not None:
                return _unwrap(found)
    return error


def _short(error: BaseException) -> str:
    if isinstance(error, ExceptionGroup):
        return "; ".join(_short(inner) for inner in error.exceptions)
    text = " ".join(str(error).split()) or type(error).__name__
    return text if len(text) <= 300 else text[:299] + "…"


def _tail(log: Path, whose: str = "callgate's") -> str:
    """The end of a stderr (``whose``: callgate's, or in C1 the suite
    servers'), for a failure message: its last three lines, so a runtime's
    error followed by a hint (docker's "See 'docker run --help'.") keeps its
    error (#12, found running the pilot)."""
    try:
        text = log.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    lines = [" ".join(line.split()) for line in text.splitlines() if line.strip()]
    # A Python process that dies at shutdown prints its own block last
    # ("Fatal Python error: ...", the runtime state, the thread's frames);
    # what came before it says why: keep that, and the block's first line.
    fatal = next(
        (i for i in range(len(lines) - 1, -1, -1) if lines[i].startswith("Fatal Python error")),
        None,
    )
    if fatal:
        lines = [*lines[:fatal][-3:], lines[fatal]]
    if not lines:
        return ""
    return f" ({whose} last log lines: {' | '.join(lines[-4:])[:500]})"
