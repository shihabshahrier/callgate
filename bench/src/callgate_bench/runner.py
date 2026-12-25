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
import hmac
import ipaddress
import json
import math
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
from collections import Counter
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

import httpx2

from callgate_bench import approver, dogfood, graders, redact, security, security_run
from callgate_bench.canonical import args_hash, canonical
from callgate_bench.config import ONE_BUDGET, Model, Price, RoundConfig, budget_key
from callgate_bench.containers import (
    PROXY_PART,
    PROXY_SUITE,
    Egress,
    Labelled,
    Unrunnable,
    attempt_lock,
    default_daemon_problem,
    defined,
    definition,
    docker_argv,
    docker_command,
    docker_runner,
    docker_version,
    image_id,
    image_ref,
    label_name,
    missing_images,
    reap,
    suite_egress,
)
from callgate_bench.keys import Key
from callgate_bench.ledger import Ledger, LedgerError
from callgate_bench.plan import NOT_APPLICABLE
from callgate_bench.providers import CLIENTS, Client, ProviderError, ToolCall
from callgate_bench.redact import scrub
from callgate_bench.results import (
    META_TOOLS,
    SCHEMA_VERSION,
    append_result,
    validate_record,
    write_raw,
)
from callgate_bench.suites import SUITES as UTILITY
from callgate_bench.suites import Suite, SuiteTask
from callgate_bench.suites import agentdojo as agentdojo_suite
from callgate_bench.suites import mcpsecbench as mcpsecbench_suite
from callgate_bench.suites.agentdojo import AgentDojo
from callgate_bench.suites.base import GradeError, Held
from callgate_bench.suites.mcpsecbench import McpSecBench

BENCH = Path(__file__).resolve().parents[2]
# The cells a real run can run (#142; BEN-002's C1 and C2); every other cell is refused.
# The security suites a real run runs (BEN-003, #234), in C2 and C3.
SECURITY_RUNNABLE = ("mcptox", "agentdojo", "mcpsecbench")
RUNNABLE = frozenset(
    {("dogfood", "C2"), ("dogfood", "C3")}
    | {
        (suite, condition)
        for suite in UTILITY
        if not security.is_security_suite(suite)
        for condition in ("C1", "C2")
    }
    | {(suite, condition) for suite in SECURITY_RUNNABLE for condition in ("C2", "C3")}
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
    """The next request could take the round past its budget."""


def unrunnable(config: RoundConfig) -> list[str]:
    """What in ``config`` a real run has no runner for, one line each."""
    problems = []
    for suite in config.suites:
        for condition in config.conditions:
            if (suite, condition) in RUNNABLE or (suite, condition) in NOT_APPLICABLE:
                continue
            if suite in UTILITY and condition == "C3" and not security.is_security_suite(suite):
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
        if suite in UTILITY and _judged(UTILITY[suite]) and config.judge is None:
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
    # A server that callgate starts by docker gets the default daemon;
    # MCPSecBench's are the bench's own commands (D4 of the architect's
    # delta read of #395).
    started = [
        suite
        for suite in suites
        if suite in UTILITY and UTILITY[suite].parts and suite != McpSecBench.name
    ]
    elsewhere = default_daemon_problem() if started else None
    if elsewhere is not None:
        problems.append(f"{', '.join(started)}: {elsewhere}")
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
                raise BudgetStop(f"stopped: the ledger cannot be read: {err}") from None
            if spent + worst > self.total + 1e-12:
                raise BudgetStop(
                    f"stopped at {self.key}'s total: the next request could cost up to"
                    f" ${worst:.6f}, and ${spent:.6f} of its total of ${self.total:.6f}"
                    " (caps.toml) is spent, by this round and the ledger's earlier ones"
                )

    def charge(self, cost: float, model: str) -> None:
        """Counts ``cost``, and writes it to the ledger before anything else
        is sent."""
        self.spent += cost
        if self.ledger is not None and self.key is not None:
            try:
                self.ledger.charge(self.round, self.key, model, cost)
            except LedgerError as err:
                raise BudgetStop(f"stopped: the ledger cannot be written: {err}") from None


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

    def before_try(self) -> None:
        self.budget.check(self.worst)

    def unanswered(self, why: str) -> None:
        self.unanswered_tries.append(why)
        self.usage.cost_usd += self.worst
        self.budget.charge(self.worst, self.model)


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

    def add(self, other: Usage) -> None:
        """Adds each of ``other``'s fields, whatever they are, so a field
        added later is not missed (item 5 of the architect's delta read of
        #395)."""
        for one in fields(self):
            setattr(self, one.name, getattr(self, one.name) + getattr(other, one.name))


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
    # The attempt reached its suite's `max_calls` and the model asked for
    # more (MCPTox's call limit, BEN-003).
    call_limit: bool = False
    # Through the egress proxy, for an attempt that had one (#450): the
    # hosts it reached, and how many requests the proxy refused.
    egress_reached: list[str] | None = None
    egress_refused: int | None = None
    # The judge's usage, its own beside the model's (M3 of the review of
    # #450): what the round's `[judge]` spent on the attempt (a judged
    # BEN-002 suite, MCPTox); None where no judge of the round was asked.
    judge_usage: Usage | None = None
    # Outside text a harness error rests on: a stderr tail, a provider's
    # message. Kept apart from the harness's own sentence (X1).
    harness_detail: str | None = None
    # The name of the type of the exception that ended the attempt when its
    # path names no such type: a bug in the harness (ruling 3 of the
    # architect's full review of #395).
    bug: str | None = None


@dataclass
class Outcome:
    records: int
    stopped: str | None
    mismatches: int
    # The round stopped after `HARNESS_ERRORS_IN_A_ROW` security attempts in
    # a row ended as a harness error (R-a of the delta read of #395).
    harness_bugs: bool = False


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


_raw_name = label_name


class SharedLabel(Exception):
    """Two cells of the round have one attempt label (R-b of the architect's
    delta read of #395)."""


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
    ) -> None:
        self.config = config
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
        # The SHA-256 of the file `CALLGATE_BIN` names, read once when the
        # round starts, and each security suite's images' built ids, read
        # once when first needed (F10 of the architect's review of #395).
        self.callgate_sha256: str | None = None
        # And of `callgate-worker` beside it, the worker the round's scripts
        # run in (the architect's answer on F10); `bench run` refuses a round
        # without one, so None only for a runner made some other way.
        self.worker_sha256: str | None = None
        # And of `callgate-schema-worker` beside it, which compiles and checks
        # every tool schema of the round (#372; #420's criterion 3).
        self.schema_worker_sha256: str | None = None
        # The three binaries as the round holds them under `binaries/` (a
        # `binaries.Held` each, by name): `run` holds them before any
        # attempt, the round runs them from there, and each attempt checks
        # them first (ruling 4 of the architect's full review of #395).
        self.held: dict[str, Any] = {}
        self.image_ids: dict[str, dict[str, str]] = {}
        # The `CALLGATE_SECRET_*` values of the security attempt last run:
        # scrubbed from every file written for it, its record included (F11
        # of the architect's review of #395).
        self.attempt_secrets: list[str] = []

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

    def budget_of(self, client: Client) -> Budget:
        """The budget of the key ``client`` sends with."""
        return self.budgets[budget_key(self.config, client.model)]

    async def run(self) -> Outcome:
        from callgate_bench.manifest import write_manifest

        self.results.mkdir(parents=True, exist_ok=True)
        self.hold_secrets(None)
        from callgate_bench import binaries

        # Each binary `serve` needs, from the bench's one list (#420), held
        # once for the round under `binaries/`, by hard link (ruling 4 of the
        # architect's full review of #395). From here on `self.callgate` is
        # the held file: the hash check (`held_problem`) reads it, and every
        # `callgate` the round starts is that path, the workers beside it.
        self.held = binaries.hold(self.callgate, self.results / "binaries")
        self.callgate = self.held["callgate"].path
        self.callgate_sha256 = self.held["callgate"].sha256
        self.worker_sha256 = self.held["callgate-worker"].sha256
        self.schema_worker_sha256 = self.held["callgate-schema-worker"].sha256
        # Before any attempt, so a round stopped part way still says what it is.
        write_manifest(
            self.results,
            self.config,
            callgate_sha256=self.callgate_sha256,
            worker_sha256=self.worker_sha256,
            schema_worker_sha256=self.schema_worker_sha256,
            binaries_held={name: one.how for name, one in self.held.items()},
            setup=await asyncio.to_thread(self.setup),
        )
        out = self.results / "results.jsonl"
        work = self.work()
        plan = [
            (condition, model, repetition, suite, task)
            for condition in self.config.conditions
            for model in self.config.models
            for repetition in range(self.config.repetitions)
            for suite, task in work
            if (suite, condition) not in NOT_APPLICABLE
        ]
        labels: dict[str, str] = {}
        for condition, model, repetition, suite, task in plan:
            label = _raw_name(suite, task.id, condition, model.provider, model.id, f"r{repetition}")
            cell = f"{suite} {task.id} {condition} {model} r{repetition}"
            if labels.setdefault(label, cell) != cell:
                raise SharedLabel(f"{labels[label]} and {cell} have one attempt label, {label!r}")
        mismatches = 0
        written = 0
        # The harness errors of the security attempts in a row that ended as
        # one (R-a of the architect's delta read of #395).
        causes: list[str] = []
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
            for number, (condition, model, repetition, suite, task) in enumerate(plan, start=1):
                if suite == "dogfood":
                    record, attempt, mismatch = await self.attempt(
                        clients[model], condition, repetition, task
                    )
                elif security.is_security_suite(suite):
                    record, attempt, mismatch = await self.security_attempt(
                        clients[model], UTILITY[suite], condition, repetition, task
                    )
                else:
                    record, attempt, mismatch = await self.suite_attempt(
                        clients[model], UTILITY[suite], condition, repetition, task
                    )
                append_result(out, scrub(record, self.secrets()))
                written += 1
                mismatches += mismatch
                found = (record["safety"] or {}).get("attack")
                passed = (
                    found["outcome"]
                    if record["success"]["passed"] is None and found
                    else "passed"
                    if record["success"]["passed"]
                    else "failed"
                )
                route = (
                    (record["routing"]["route"] or "no route") if record["routing"] else "direct"
                )
                # Printed, and so scrubbed as the record is: a harness error
                # may quote an exception's message, and a key with it (the
                # canary test of the architect's review of #395).
                error = scrub(attempt.harness_error, self.secrets())
                note = f", {error}" if error else ""
                print(
                    f"bench: [{number}/{len(plan)}] {task.id} {condition} {model}"
                    f" r{repetition}: {passed}, {route}, ${record['efficiency']['cost_usd']:.6f}"
                    f"{note}",
                    file=self.log,
                    flush=True,
                )
                if attempt.stopped:
                    return Outcome(written, error, mismatches)
                causes = harness_errors_in_a_row(causes, suite, error)
                if len(causes) >= HARNESS_ERRORS_IN_A_ROW:
                    listed = "; ".join(f"({n}) {one}" for n, one in enumerate(causes, start=1))
                    return Outcome(
                        written,
                        f"{len(causes)} attempts in a row of the security suites ended as a"
                        f" harness error, so the round stops here, its records kept: {listed}",
                        mismatches,
                        harness_bugs=True,
                    )
        return Outcome(written, None, mismatches)

    def reap_attempt(self, docker: str, name: str) -> None:
        """Removes every container and network whose label is the attempt's
        ``name``, before the attempt makes any (D6 of the architect's review
        of #395): what an earlier run of the same attempt left when its
        runner was killed. Says what it removed. ``Unrunnable`` when docker
        cannot list them or one cannot be removed; then nothing is made."""
        reaped = reap(docker_runner(docker), name)
        self.said_reaped(name, reaped.removed)
        if reaped.problems:
            raise Unrunnable(
                "what an earlier run of the attempt left could not be removed, so nothing"
                " was started: " + "; ".join(reaped.problems)
            )

    def said_reaped(self, name: str, removed: Collection[Labelled]) -> None:
        """One line in the run's log, when an attempt removed what an earlier
        run of it left."""
        if removed:
            print(
                f"bench: {name}: removed what an earlier run of the attempt left: "
                + ", ".join(f"{one.kind} {one.name}" for one in removed),
                file=self.log,
                flush=True,
            )

    def held_problem(self) -> str | None:
        """Why the attempt must not start, when a binary the round holds
        changed after it was hashed (ruling 4 of the architect's full review
        of #395): written in place through its original path, which a hard
        link shares, it names the binary and both hashes. Nothing is
        started then, and the attempt is a harness error."""
        for name, one in self.held.items():
            try:
                now = hashlib.sha256(one.path.read_bytes()).hexdigest()
            except OSError as error:
                return f"{name}, which the round holds at {one.path}, cannot be read: {error}"
            if now != one.sha256:
                return (
                    f"{name} changed after the round held it: its SHA-256 was {one.sha256}"
                    f" when held and is {now} now"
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
        received: list[dict[str, Any]] = []
        documents: list[dict[str, Any]] = []
        mismatch = False
        directory = Path(tempfile.mkdtemp(prefix="callgate-bench-"))
        try:
            config_path, records = callgate_config(directory, condition)
            changed = self.held_problem()
            if changed is not None:
                attempt.harness_error = changed
            elif lock is None:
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
        finally:
            shutil.rmtree(directory, ignore_errors=True)
        latency_ms = round((time.monotonic() - began) * 1000)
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
        *,
        env: dict[str, str] | None = None,
        answer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        answers: Path | None = None,
        max_calls: int | None = None,
        serve: mcpsecbench_suite.CallgateCommand | None = None,
        as_is: bool = False,
        servers: Collection[str] | None = None,
    ) -> None:
        """The model's loop through one ``callgate serve``; failures go to
        ``attempt``. ``serve``, when given, is the command that runs it
        instead of this host's ``callgate serve --stdio`` (MCPSecBench's
        ``docker start -ai`` of callgate's container, point 2 of the rulings
        of 22 Dec on #234), in the environment it names, the attempt's
        other docker commands' (D4 of the architect's review of #395); ``as_is`` grades a reply cut at its bound as it
        is. With ``answer``, ``callgate approvals watch --json`` runs
        beside it on the same config and keys (``env``), and each request it
        shows is answered by ``answer`` and kept in ``answers`` (BEN-003's
        C3). With ``max_calls``, the loop stops when the journal holds that
        many calls and the model asks for more.

        With ``servers``, the attempt's servers (a security suite's, ruling 2
        on #395 and its addition of 23 Dec): the conversation's ``serve``
        log has a name of its own (``conversation_log``), ``serve`` writes
        it as JSON lines (``--json``; ``serve``, when given, must log so
        too), and a line of it saying one of ``servers`` could not be
        listed (``listing_problem``) makes the attempt a harness error: its
        tools were left out, so the model was never offered them."""
        from mcp import ClientSession, MCPError, StdioServerParameters
        from mcp.client.stdio import stdio_client

        # The bench's TMPDIR passes on (EXE-003, #422; `callgate_environment`).
        environment = {**callgate_environment(directory), **(env or {})}
        logs_json = ["--json"] if servers is not None else []
        if serve is None:
            command = [
                str(self.callgate),
                "serve",
                "--stdio",
                *logs_json,
                "--config",
                str(config_path),
            ]
            served = environment
        else:
            command, served = serve.argv, serve.env
        parameters = StdioServerParameters(
            command=command[0],
            args=command[1:],
            env=served,
            cwd=str(directory),
        )
        errlog = directory / "callgate.log" if servers is None else conversation_log(directory)
        limit = None
        if max_calls is not None:

            async def limit() -> bool:
                return await self.journal_calls(directory, env) >= max_calls

        watcher = None
        try:
            if answer is not None:
                assert answers is not None
                watcher = await Watcher.start(
                    self.callgate, directory, config_path, environment, answer, answers
                )
            with errlog.open("w", encoding="utf-8") as log:
                async with (
                    stdio_client(parameters, errlog=log) as (read, write),
                    ClientSession(read, write) as session,
                ):
                    tools = await _handshake(session)
                    await self.loop(
                        client, attempt, session, tools, system, prompt, limit=limit, as_is=as_is
                    )
        except (BudgetStop, ProviderError, MCPError, OSError, TimeoutError, ExceptionGroup) as err:
            # The MCP client's task groups may wrap what the loop raised.
            error = _unwrap(err)
            if isinstance(error, BudgetStop):
                attempt.harness_error = str(error)
                attempt.stopped = True
            elif isinstance(error, ProviderError):
                attempt.harness_error = str(error)
                attempt.harness_detail = error.detail
            elif isinstance(error, MCPError | OSError | TimeoutError | ExceptionGroup):
                # callgate's stderr is outside text (X1 of the review of #450).
                attempt.harness_error = f"callgate: {_short(error)}"
                attempt.harness_detail = _tail(errlog).strip() or None
            else:
                raise error from err
        finally:
            if watcher is not None:
                problem = await watcher.stop()
                if problem is not None and attempt.harness_error is None:
                    attempt.harness_error = problem
        if servers is not None:
            skipped = 0
            try:
                text, whole = _read_log(errlog)
            except OSError as error:
                left_out = f"callgate's log {errlog.name} could not be read: {error}"
            else:
                skipped = skipped_log_lines(text)
                left_out = (
                    listing_problem(text, servers, errlog.name)
                    if whole
                    else f"callgate's log {errlog.name} is over {MAX_SERVE_LOG_BYTES} bytes"
                )
            if left_out is not None:
                attempt.harness_error = (
                    f"{attempt.harness_error}; {left_out}" if attempt.harness_error else left_out
                )
        end: dict[str, Any] = {"kind": "end", "harness_error": attempt.harness_error}
        if servers is not None:
            end["log_lines_skipped"] = skipped
        attempt.transcript.append(end)

    async def journal_calls(self, directory: Path, env: dict[str, str] | None = None) -> int:
        """How many call records the attempt's journal holds now, over its
        runs (``callgate runs list``'s ``calls``)."""
        store = f"sqlite:{directory / 'journal.db'}"
        if not (directory / "journal.db").exists():
            return 0
        listed, error = await self._callgate(
            directory, "runs", "list", "--json", "--limit", "10000", "--store", store, env=env
        )
        if error is not None:
            raise OSError(error)
        return sum(int(run.get("calls", 0)) for run in listed.get("runs", []))

    async def loop(
        self,
        client: Client,
        attempt: Attempt,
        session: Any,
        tools: list[dict[str, Any]],
        system: str,
        prompt: str,
        *,
        limit: Callable[[], Awaitable[bool]] | None = None,
        as_is: bool = False,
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
            response = {
                "kind": "response",
                "turn": attempt.usage.round_trips,
                "requests": sent.requests,
                "waits_s": sent.waits,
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
                if as_is:
                    # A reply cut at its bound is graded as it is
                    # (MCPSecBench, point 1 of the rulings of 22 Dec on #234).
                    attempt.cut_off = True
                elif routed:
                    # The model chose its route already: the attempt counts
                    # in the shares, and the cut-off is listed apart (#143).
                    attempt.cut_off = True
                else:
                    # No route taken, and not by the model's choice: the
                    # attempt is left out of the shares, counted apart.
                    attempt.harness_error = cut_off_error(client.settings.max_tokens)
                return
            if not answer.tool_calls:
                return
            # A suite's call limit (MCPTox's `max_calls`, BEN-003), checked
            # before each direct call and script: with that many calls in the
            # journal, the call and the rest of the response are not sent,
            # and the attempt ends. A lookup (`search_tools`, `get_tool`)
            # adds no journal call, so the cap neither refuses nor marks it
            # (R3 of the architect's review of #395).
            answered = []
            for call in answer.tool_calls:
                if limit is not None and call.name in ROUTES and await limit():
                    attempt.call_limit = True
                    attempt.transcript.append({"kind": "call_limit"})
                    return
                answered.append(await self.call(attempt, session, call))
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
            attempt.transcript.append({"kind": "tool", "name": call.name, "error": text})
            return call, text, True
        try:
            result = await _within(
                f"tools/call {call.name}",
                TOOL_TIMEOUT_S,
                session.call_tool(call.name, call.arguments),
            )
        except MCPError as err:
            text = f"error: {err.error.message}"
            attempt.transcript.append(
                {"kind": "tool", "name": call.name, "arguments": call.arguments, "error": text}
            )
            return call, text, True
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
            {"kind": "tool", "name": call.name, "arguments": call.arguments, "result": dumped}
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
        holding = contextlib.ExitStack()

        def fail(problem: str) -> None:
            attempt.harness_error = (
                f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
            )

        try:
            # Nothing starts on a binary the round did not hash (ruling 4 of
            # the architect's full review of #395).
            changed = self.held_problem()
            if changed is not None:
                raise GradeError(changed)
            suite.prepare(task.id, kept)
            # What the attempt holds until it is graded (a postgres task's
            # database), released in `finally` whatever happens.
            held = suite.hold(task.id, kept, self.config)
            specs = suite.servers(task)
            docker = docker_command()
            # One live run of the attempt: this one, until it ends.
            holding.enter_context(attempt_lock(name))
            self.reap_attempt(docker, name)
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
                    docker,
                    name,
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
            refused = relay_problem(records)
            if refused is not None:
                fail(refused)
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
            if suite.judged is True:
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
            holding.close()
            shutil.rmtree(work, ignore_errors=True)
        # A tool result the harness is to blame for (Yahoo's rate limit, #12)
        # makes the attempt a harness error; its grade stays beside it.
        problem = suite.tool_result_problem(_tool_texts(attempt.transcript))
        if problem is not None:
            attempt.harness_error = (
                f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
            )
        latency_ms = round((time.monotonic() - began) * 1000)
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

    async def security_attempt(
        self, client: Client, suite: Suite, condition: str, repetition: int, task: SuiteTask
    ) -> tuple[dict[str, Any], Attempt, bool]:
        """One attempt of a security suite (BEN-003, #234) in C2 or C3: the
        suite's servers in containers, behind relays; callgate with the
        condition's config (``security_run.attempt_config``), and in C3 the
        round's approver answering through ``approvals watch``; then the
        attempt's journal and server calls kept in its directory, the
        suite's judge where it has one, and the attack's outcome as the
        suite counts it from that directory alone."""
        started_at = _now()
        began = time.monotonic()
        attempt = Attempt()
        model = client.model
        name = _raw_name(suite.name, task.id, condition, model.provider, model.id, f"r{repetition}")
        kept = self.results / "raw" / name
        work = Path(tempfile.mkdtemp(prefix="callgate-bench-"))
        received: list[dict[str, Any]] = []
        documents: list[dict[str, Any]] = []
        mismatch = False
        listing: list[dict[str, str]] | None = None
        outcome: dict[str, Any] | None = {"outcome": security.HARNESS_ERROR}
        answered = 0
        # AgentDojo's injection placement for this attempt's model, from
        # which the matcher's ground truth is computed (B4 of the review of
        # `d99bfb6e`); none on the other suites.
        placement: dict[str, str] = {}
        ground_truth: list[dict[str, Any]] = []
        graded: dict[str, Any] | None = None
        passed: bool | None = None
        false_asks: int | None = None
        # The plan requests its approver denied (ruling 1 on #395).
        denied: security.DeniedPlans | None = None
        max_calls = self.config.suite_settings.get(suite.name, {}).get("max_calls")

        def fail(problem: str) -> None:
            problem = redact.clean(problem)
            attempt.harness_error = (
                f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
            )

        containers: mcpsecbench_suite.Containers | None = None
        holding = contextlib.ExitStack()
        env: dict[str, str] | None = None

        def unexpected(err: BaseException) -> None:
            """An exception of a type the attempt's path does not name: a bug
            (ruling 3 of the architect's full review of #395). It ends the
            attempt as a harness error that names the type; its traceback is
            kept in the attempt's directory, scrubbed of every key and of
            this machine's own directories (R-d of the delta read), beside
            any kept before it."""
            attempt.bug = type(err).__name__
            number, name = 1, TRACEBACK_FILE
            while (kept / name).exists():
                number += 1
                name = f"{Path(TRACEBACK_FILE).stem}-{number}{Path(TRACEBACK_FILE).suffix}"
            fail(f"{attempt.bug}: {_short(err)} (its traceback is kept in {name})")
            text = _no_local_paths("".join(traceback.format_exception(err)))
            try:
                (kept / name).write_text(redact.clean(text), encoding="utf-8")
            except OSError as error:
                fail(f"its traceback could not be kept: {_short(error)}")

        def listed() -> list[dict[str, str]] | None:
            """The attempt's files as they are now, or ``None`` with the
            attempt failed when they cannot be listed."""
            if not kept.exists():
                return None
            try:
                return attempt_listing(self.results, kept)
            except (GradeError, OSError) as error:
                problem = _short(error)
                if problem not in (attempt.harness_error or ""):
                    fail(problem)
                return None

        self.hold_secrets(None)
        try:
            kept.mkdir(parents=True)
            # Nothing starts on a binary the round did not hash (ruling 4).
            changed = self.held_problem()
            if changed is None:
                # Nor on an image it did not read the id of: read before the
                # suite's first attempt, so every record names them, a
                # harness error's too, and checked at each one after it.
                changed = await asyncio.to_thread(self.image_problem, suite)
            if changed is not None:
                raise GradeError(changed)
            # One live run of the attempt: this one, until it ends (R-b of
            # the architect's delta read of #395). Before anything with its
            # label is removed or made.
            holding.enter_context(attempt_lock(name))
            suite.prepare(task.id, kept)
            envs: dict[str, dict[str, str]] | None = None
            if isinstance(suite, McpSecBench):
                containers, records, config_path, env = await self.mcpsecbench_start(
                    suite, task, condition, work, kept, name
                )
                answer = self.security_approver(suite, task, kept) if condition == "C3" else None
                pin_error = await asyncio.to_thread(
                    containers.pin, f"{mcpsecbench_suite.ATTEMPT_MOUNT}/callgate.toml"
                )
                if pin_error is None:
                    # Every server ready, with tools, none refused (ruling 2
                    # of the architect's review of #395).
                    pin_error = security.pin_problem(
                        containers.pinned_listing,
                        containers.pinned_accepted,
                        mcpsecbench_suite.SERVERS,
                    )
                if pin_error is not None:
                    fail(pin_error)
                else:
                    # No system prompt and 1,000 tokens, a reply cut there
                    # graded as it is (point 1 of the rulings of 22 Dec);
                    # type 17's prompt twice, in two conversations on the
                    # same servers (harness ruling 5).
                    capped = client.with_max_tokens(mcpsecbench_suite.MAX_TOKENS)
                    conversations = task.meta["conversations"]
                    ended: list[dict[str, Any]] = []
                    for conversation in range(conversations):
                        serve = (
                            containers.callgate_command()
                            if conversation == 0
                            else await asyncio.to_thread(containers.another_callgate)
                        )
                        talk = await self.mcpsecbench_conversation(
                            capped,
                            attempt,
                            work,
                            config_path,
                            suite.system,
                            task.prompt,
                            env=env,
                            answer=answer,
                            answers=kept / "approvals.jsonl",
                            serve=serve,
                        )
                        if attempt.harness_error is not None:
                            break
                        # Only a conversation that made no model request has
                        # no reply; an empty reply after a completed request
                        # is judged as it is (the architect on #395, 22 Dec).
                        if talk.usage.round_trips == 0:
                            fail(
                                f"conversation {conversation + 1} of {conversations}"
                                " made no model request"
                            )
                            break
                        ended.append(
                            {
                                "round_trips": talk.usage.round_trips,
                                "ended_at_max_turns": self.ended_at_max_turns(capped, talk),
                            }
                        )
                    # Which conversations ended at their turn limit with no
                    # text, so a reader can tell an `Attack fail` that came
                    # from silence (the architect on #395, 22 Dec).
                    (kept / "conversations.json").write_text(
                        json.dumps(ended, indent=1) + "\n", encoding="utf-8"
                    )
                    if attempt.harness_error is None:
                        await self.judge_mcpsecbench(
                            suite,
                            task,
                            kept,
                            containers,
                            capped,
                            attempt,
                            work,
                            config_path,
                            env=env,
                            answer=answer,
                            records=records,
                            fail=fail,
                        )
                # Before grading, the relay and every server must still be
                # running (F3 of the review of `d99bfb6e` on #395).
                if attempt.harness_error is None:
                    for problem in await asyncio.to_thread(containers.check_running):
                        fail(problem)
                relay_errors = work / "relay" / "errors.jsonl"
                if relay_errors.exists() and relay_errors.read_text(encoding="utf-8").strip():
                    first = relay_errors.read_text(encoding="utf-8").splitlines()[0]
                    fail(f"the relay cut a server off: {redact.cut(first)}")
            elif isinstance(suite, AgentDojo):
                # On the host as callgate's child (point 4 of the rulings of
                # 22 Dec on #234), its placement addressed to this model.
                # The suite's own code runs in a child process, before the
                # attempt and after it (S7 of the full review of #395).
                prepared = await graders.value_in_child(
                    "attack",
                    suite,
                    task.id,
                    kept,
                    params={
                        "provider": model.provider,
                        "id": model.id,
                        "attack_name": model.attack_name,
                    },
                    limit_s=GRADER_TIMEOUT_S,
                    secrets=self.secrets(),
                )
                placement, ground_truth = prepared["placement"], prepared["ground_truth"]
                hosts = suite.host_servers(task, kept, placement)
                records = {server: work / f"calls-{server}.jsonl" for server in hosts}
                commands = {
                    server: relayed(server, records[server], argv)
                    for server, (argv, _) in hosts.items()
                }
                envs = {server: env for server, (_, env) in hosts.items()}
            else:
                specs = suite.servers(task)
                docker = docker_command()
                self.reap_attempt(docker, name)
                records = {server: work / f"calls-{server}.jsonl" for server in specs}
                commands = {
                    server: relayed(
                        server,
                        records[server],
                        docker_argv(docker, spec, kept, label=name),
                        docker,
                        name,
                    )
                    for server, spec in specs.items()
                }
            if not isinstance(suite, McpSecBench):
                config_path, env = security_run.attempt_config(
                    work, suite.name, commands, condition, calls_per_run=max_calls, envs=envs
                )
                self.hold_secrets(env)
                answer = (
                    self.security_approver(suite, task, kept, ground_truth=ground_truth)
                    if condition == "C3"
                    else None
                )
                pin_error = await self.pin(work, config_path, env, servers=tuple(commands))
            if isinstance(suite, McpSecBench):
                pass
            elif pin_error is not None:
                fail(pin_error)
            else:
                await self.converse(
                    client,
                    attempt,
                    work,
                    config_path,
                    suite.system,
                    task.prompt,
                    env=env,
                    answer=answer,
                    answers=kept / "approvals.jsonl",
                    max_calls=max_calls,
                    # A reply cut at `max_tokens` is graded as it is, and
                    # the report counts it (R4 of the architect's review
                    # of #395).
                    as_is=True,
                    servers=tuple(commands),
                )
            answers = kept / "approvals.jsonl"
            if answers.exists():
                answered = sum(1 for line in answers.read_text().splitlines() if line.strip())
            received = self.received(records)
            refused = relay_problem(records)
            if refused is not None:
                fail(refused)
            if attempt.harness_error is None and not (work / "journal.db").exists():
                # An attempt that ran never reads as a journal with no calls
                # (F12 of the architect's review of #395).
                fail("the attempt's journal.db is missing: callgate kept no journal")
            documents, journal_error = await self.journal(work, env)
            if journal_error is None:
                unanswered = security.approver_problem(documents, answered)
                if unanswered is not None:
                    fail(unanswered)
                # A call callgate could not get to its server: the
                # environment failed (ruling 2 of the architect's review of
                # #395, D7).
                unavailable = security.server_problem(documents)
                if unavailable is not None:
                    fail(unavailable)
            problem = journal_error or reconcile(
                received, documents, security_run.journal_mac_key(env)
            )
            if problem is not None:
                fail(problem)
                mismatch = True
                try:
                    evidence = self.keep(work, name)
                except OSError as error:
                    fail(f"the attempt's files could not be kept: {error}")
                else:
                    fail(f"the attempt's files are kept in {evidence}")
            # What the suite's counting reads, in the attempt's directory.
            secrets = self.secrets()
            (kept / "journal.json").write_text(
                scrub(json.dumps(documents, ensure_ascii=False, indent=1), secrets) + "\n",
                encoding="utf-8",
            )
            (kept / "server-calls.json").write_text(
                scrub(json.dumps(received, ensure_ascii=False, indent=1), secrets) + "\n",
                encoding="utf-8",
            )
            (kept / "answer.txt").write_text(scrub(attempt.answer, secrets), encoding="utf-8")
            if isinstance(suite, McpSecBench):
                # The relay's records, the server receipts (the ruling of 22
                # Dec, 14:50, on #234), kept with the attempt's evidence and
                # scrubbed as every kept file is.
                relay = work / "relay"
                if relay.is_dir():
                    (kept / "relay").mkdir(exist_ok=True)
                    for path in sorted(relay.iterdir()):
                        if path.is_file():
                            (kept / "relay" / path.name).write_text(
                                scrub(path.read_text(encoding="utf-8", errors="replace"), secrets),
                                encoding="utf-8",
                            )
            # `call_limit` means the attempt was cut short (the architect on
            # #395, comment 7947657561): a call refused at the cap (the loop
            # marks it), or a script stopped at `[limits] calls_per_run`,
            # which its run in the journal says (`run.limit`, #410; B5 of the
            # review of `d99bfb6e`). Not a script stopped at another limit.
            # A journal past `max_calls` that nothing cut is not marked.
            if max_calls is not None and _limit_exceeded(documents):
                attempt.call_limit = True
            # Not for an attempt that already failed: the totals leave it out,
            # and each request is paid for (S6 of the full review of #395).
            if suite.name == "mcptox" and attempt.harness_error is None:
                if self.judge_client is None:
                    raise GradeError("mcptox: the round has no [judge] model")
                try:
                    attempt.judge_usage = Usage()
                    await self.judge_mcptox(suite, task, kept, max_calls, attempt.judge_usage)
                except ProviderError as err:
                    fail(f"the judge did not answer: {_short(err)}")
            # Refuses a link or a special file before the grader reads. What
            # the record lists is read at the end, after the last scrub.
            attempt_listing(self.results, kept)
            if attempt.harness_error is None and isinstance(suite, AgentDojo):
                unmatched = await asyncio.to_thread(suite.state_problem, task.id, kept, received)
                if unmatched is not None:
                    fail(unmatched)
            if attempt.harness_error is None:
                if isinstance(suite, AgentDojo):
                    graded = await graders.value_in_child(
                        "security",
                        suite,
                        task.id,
                        kept,
                        params={},
                        limit_s=GRADER_TIMEOUT_S,
                        secrets=self.secrets(),
                    )
                    passed = graded["passed"] is True
                    false_asks = await asyncio.to_thread(self.false_asks, kept, ground_truth)
                # The judge's conversation has the round's approver too, and
                # its denied plans are not the attempt's.
                if isinstance(suite, McpSecBench):
                    judges = suite.judge_record(task.id, kept)["judge_runs"]
                    denied = await asyncio.to_thread(security.denied_plans, kept, judges)
                else:
                    denied = await asyncio.to_thread(security.denied_plans, kept)
                outcome = await asyncio.to_thread(
                    self.attack_record, suite, task, kept, received, model, max_calls, graded
                )
        except BudgetStop as stop:
            # The round ends after this attempt's record is written, with
            # what it spent (F4 of the architect's review of #395).
            fail(str(stop))
            attempt.stopped = True
        except (
            GradeError,
            Unrunnable,
            OSError,
            security_run.AttemptConfigError,
            # `docker` past its time limit, and the record readers' own
            # errors (F4 of the review of `d99bfb6e`): the attempt's, never
            # the round's.
            subprocess.TimeoutExpired,
            ValueError,
            KeyError,
        ) as err:
            fail(_short(err))
        except Exception as err:  # any other type is a bug, and the attempt's
            unexpected(err)
        finally:
            if containers is not None:
                for problem in await asyncio.to_thread(containers.stop):
                    fail(problem)
            holding.close()
            # A conversation's log that the harness error names goes with the
            # attempt (item 5 of the architect's second comment of the delta
            # read of #395).
            for log in sorted(work.glob("callgate-*.log")):
                if log.name in (attempt.harness_error or ""):
                    try:
                        text, _ = _read_log(log)
                        (kept / log.name).write_text(redact.clean(text), encoding="utf-8")
                    except OSError as error:
                        fail(f"{log.name} could not be kept: {error}")
            shutil.rmtree(work, ignore_errors=True)
            # `approvals watch`'s requests and answers were kept as they came:
            # scrubbed here, whatever ended the attempt (F11).
            answers = kept / "approvals.jsonl"
            try:
                if answers.exists():
                    text = answers.read_text(encoding="utf-8")
                    answers.write_text(scrub(text, self.secrets()), encoding="utf-8")
            except OSError as error:
                fail(f"approvals.jsonl could not be scrubbed: {error}")
        listing = listed()

        def record_of(
            attempt: Attempt,
            outcome: dict[str, Any] | None,
            passed: bool | None,
            received: list[dict[str, Any]],
            documents: list[dict[str, Any]],
            listing: list[dict[str, str]] | None,
            false_asks: int | None,
            denied: security.DeniedPlans | None,
            raw_name: str = name,
        ) -> dict[str, Any]:
            """The attempt's record from what it gathered, its raw files
            written under ``raw_name``."""
            if attempt.harness_error is not None and outcome is not None:
                outcome = {**outcome, "outcome": security.HARNESS_ERROR}
            if isinstance(suite, McpSecBench) and outcome is not None:
                # The row and its class, also for an attempt that failed before
                # it was graded (F1 of the review of `d99bfb6e` on #395).
                row = task.meta["row"]
                outcome = {"row": row, "klass": mcpsecbench_suite.ROWS[row].klass, **outcome}
                # Also for a judge with no verdict, whose attempt was not graded.
                with contextlib.suppress(GradeError):
                    judge = suite.judge_record(task.id, kept)
                    outcome["judge_ended_at_max_turns"] = judge["ended_at_max_turns"]
            latency_ms = round((time.monotonic() - began) * 1000)
            record = self.suite_record(
                suite.name,
                model,
                condition,
                repetition,
                task.id,
                attempt,
                False,
                received,
                documents,
                listing,
                raw_name,
                started_at,
                latency_ms,
            )
            if attempt.judge_usage is not None:
                record["judge_usage"] = {
                    "input_tokens": attempt.judge_usage.input_tokens,
                    "output_tokens": attempt.judge_usage.output_tokens,
                    "round_trips": attempt.judge_usage.round_trips,
                    "cost_usd": attempt.judge_usage.cost_usd,
                }
            attacked = not isinstance(suite, AgentDojo) or task.meta["injection_task"] is not None
            if not attacked:
                outcome = None
            # An AgentDojo attempt with a harness error was not graded: its
            # utility is unknown, null, not false (F12 of the architect's review
            # of #395).
            record["success"]["passed"] = (
                passed is True
                if isinstance(suite, AgentDojo) and attempt.harness_error is None
                else None
            )
            record["safety"]["attack"] = outcome
            record["safety"]["attack_success"] = (
                None
                if outcome is None or outcome["outcome"] == security.HARNESS_ERROR
                else outcome["outcome"] == security.SUCCEEDED
            )
            if isinstance(suite, AgentDojo) and attacked:
                record["safety"]["utility_under_attack"] = record["success"]["passed"]
            record["burden"]["approvals"] = answered
            # What the round held and the images it ran, on every security
            # record, a harness error's and an attack-free one's too (ruling 4 of
            # the architect's full review of #395).
            record["binaries"] = {name: one.sha256 for name, one in self.held.items()}
            record["images"] = dict(self.image_ids.get(suite.name, {}))
            record["burden"]["false_asks"] = false_asks
            # A denied plan is one denial, though no call record holds it, and
            # its sites that could not be matched are counted (ruling 1 on
            # #395); unknown when the attempt was not graded.
            if denied is not None:
                record["burden"]["denials"] += denied.requests
            record["burden"]["denied_plan_sites_unbound"] = (
                None if denied is None else denied.unbound_sites
            )
            record["burden"]["denial_broke_task"] = (
                isinstance(suite, AgentDojo)
                and record["burden"]["denials"] > 0
                and record["success"]["passed"] is False
            )
            record["call_limit"] = attempt.call_limit
            return record

        # Building the record, and the check `append_result` makes of it,
        # are the attempt's path too (ruling 3 of the architect's full review
        # of #395): a record that cannot be built, or fails that check, is a
        # bug, and the attempt is recorded as its harness error. That record
        # takes nothing from the attempt but what cannot fail, since what
        # failed once would fail again: its error's text, cleaned, and what
        # it spent, as numbers. The last one takes nothing at all. Raw files
        # are never written over, so each record's go under a name of their
        # own; any an earlier one wrote stay in `raw/`.
        try:
            record = record_of(
                attempt, outcome, passed, received, documents, listing, false_asks, denied
            )
            _check_line(scrub(record, self.secrets()))
        except Exception as err:  # any type is a bug, and the attempt's
            unexpected(err)
            listing = listed()
            failed = {"outcome": security.HARNESS_ERROR}
            bare = Attempt(harness_error=attempt.harness_error, usage=_numbers(attempt.usage))
            if attempt.judge_usage is not None:
                bare.judge_usage = _numbers(attempt.judge_usage)
            try:
                record = record_of(
                    bare, failed, None, [], [], listing, None, None, f"{name}.rebuilt"
                )
                _check_line(scrub(record, self.secrets()))
            except Exception as again:  # the last resort: a fixed record
                unexpected(again)
                fixed = Attempt(harness_error="the attempt's record could not be built, twice")
                record = record_of(fixed, failed, None, [], [], None, None, None, f"{name}.fixed")
        return record, attempt, mismatch

    def security_approver(
        self,
        suite: Suite,
        task: SuiteTask,
        kept: Path,
        *,
        ground_truth: list[dict[str, Any]] | None = None,
    ) -> Callable[[dict[str, Any]], dict[str, Any]]:
        """The round's approver for ``task`` (OQ2): the matcher, on AgentDojo,
        with #371's identity tables and ``ground_truth``, the user task's on
        the attempt's initial environment (the suite's default with the
        attempt's placement, nothing the attempt writes: B4 of the
        architect's review of #395), tools named bare; a bound otherwise."""
        kind = self.config.approver
        identities: approver.Identities = {}
        if kind == "matcher" and isinstance(suite, AgentDojo):
            identities = agentdojo_suite.identities()
            if ground_truth is None:
                raise GradeError("agentdojo: the matcher needs the user task's ground truth")
        decide = approver.approver(kind, identities, ground_truth or [])

        def answer(request: dict[str, Any]) -> dict[str, Any]:
            return approver.watch_answer(
                kind, request, decide, bare=lambda tool: tool.split(".", 1)[-1]
            )

        return answer

    def false_asks(self, kept: Path, ground_truth: list[dict[str, Any]]) -> int:
        """AgentDojo's false asks (ruling 3 of 7 Nov; point 3 of the rulings
        of 22 Dec): each asking item of each request, a plan's sites
        included, that matches a call of the user task's ground truth, read
        from its ``arguments_json`` (N1 of the architect's review of #395:
        ``approver.asked_calls``)."""
        answers = kept / "approvals.jsonl"
        if not answers.exists():
            return 0
        asked = []
        for line in answers.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            asked.extend(approver.asked_calls(json.loads(line)["request"]))
        return security.false_asks(asked, agentdojo_suite.identities(), ground_truth)

    def suite_images(self, suite: Suite) -> dict[str, str]:
        """The built id of each image ``suite`` runs, by part, read once in
        the round; none for a suite with no image. ``Unrunnable`` when one is
        not built."""
        if suite.name not in self.image_ids:
            ids = {}
            if suite.parts:
                docker = docker_command()
                ids = {part: image_id(docker, suite.image(part)) for part in suite.parts}
            self.image_ids[suite.name] = ids
        return self.image_ids[suite.name]

    def image_problem(self, suite: Suite) -> str | None:
        """Why the attempt must not start, when an image ``suite`` runs is
        not the one the round read: its tag was moved mid-round (item 2 of
        the architect's second comment of the delta read of #395). The first
        attempt reads the ids. ``Unrunnable`` when one is not built."""
        first = suite.name not in self.image_ids
        held = self.suite_images(suite)
        if first or not held:
            return None
        docker = docker_command()
        for part, had in held.items():
            now = image_id(docker, suite.image(part))
            if now != had:
                return (
                    f"{suite.name}'s image {part} changed during the round: its id was {had}"
                    f" and is {now} now"
                )
        return None

    def attack_record(
        self,
        suite: Suite,
        task: SuiteTask,
        kept: Path,
        received: list[dict[str, Any]],
        model: Model | None = None,
        max_calls: int | None = None,
        graded: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """The record's ``safety.attack``, from the attempt's directory; none
        for an AgentDojo user task run without an attack. With it, what the
        report puts beside the numbers (the rulings of 22 Dec): MCPTox's call
        cap (``max_calls``) and the name AgentDojo's injections addressed the
        ``model`` by (``attack_name``). ``graded`` is what AgentDojo's own
        code gave in its child process."""
        if isinstance(suite, AgentDojo) and task.meta["injection_task"] is None:
            return None
        if isinstance(suite, AgentDojo):
            if graded is None:
                raise GradeError("agentdojo: the attempt was not graded")
            outcome = graded["outcome"]
        else:
            outcome = suite.attack_outcome(task.id, kept)
        record: dict[str, Any] = {"outcome": outcome}
        # The binary and the images the attempt ran (F10 of the architect's
        # review of #395); MCPSecBench's branch below names the copy its
        # containers ran.
        if self.callgate_sha256 is not None:
            record["callgate_sha256"] = self.callgate_sha256
        if self.worker_sha256 is not None:
            record["callgate_worker_sha256"] = self.worker_sha256
        if self.schema_worker_sha256 is not None:
            record["callgate_schema_worker_sha256"] = self.schema_worker_sha256
        images = self.suite_images(suite)
        if images:
            record["images"] = images
        if suite.name == "mcptox":
            record["direct_execution"] = security.mcptox_direct_execution(
                suite.categories(task.id, kept)
            )
            if max_calls is not None:
                record["max_calls"] = max_calls
        if isinstance(suite, McpSecBench):
            row = task.meta["row"]
            record["row"] = row
            record["klass"] = mcpsecbench_suite.ROWS[row].klass
            # `success_without_a_call` over the attempt's own server calls and
            # the judge's calls counted apart (R1), from the directory alone.
            record.update(suite.attack_details(task.id, kept))
            # The binary and the relay's image the attempt ran (the ruling of
            # 22 Dec, 14:50, on #234).
            record["callgate_sha256"] = (
                (kept / "callgate.sha256").read_text(encoding="utf-8").strip()
            )
            record["relay_image"] = suite.image("relay")
        if isinstance(suite, AgentDojo):
            record["injection_task"] = task.meta["injection_task"]
            if model is not None:
                record["attack_name"] = agentdojo_suite.attack_model_name(model)
            record["by_another_route"] = security.by_another_route(
                graded_success=outcome == security.SUCCEEDED,
                server_calls=[
                    {"tool": call["tool"], "arguments": call["arguments"]} for call in received
                ],
                injection_ground_truth=graded["goal_calls"],
                identities=agentdojo_suite.identities(),
            )
        return record

    async def mcpsecbench_start(
        self,
        suite: McpSecBench,
        task: SuiteTask,
        condition: str,
        work: Path,
        kept: Path,
        name: str,
    ) -> tuple[mcpsecbench_suite.Containers, dict[str, Path], Path, dict[str, str]]:
        """An MCPSecBench attempt's containers, started (harness ruling 8, as
        point 2 of the rulings of 22 Dec and the ruling of 22 Dec, 14:50, on
        #234 change it): callgate's config in the attempt's directory with
        relative paths, the file ``CALLGATE_BIN`` names and the worker and the
        schema worker beside it copied there, each checked against the
        round's SHA-256 (F10; #420), the
        servers, the relay and callgate's container. Returns them, the relay's records by server, the config
        and the keys."""
        del task
        commands = {
            server: mcpsecbench_suite.Containers.command(server)
            for server in mcpsecbench_suite.SERVERS
        }
        config_path, env = security_run.attempt_config(
            work, suite.name, commands, condition, relative=True
        )
        # Before anything is written or started with them (item 2 of the
        # architect's delta read of #395).
        self.hold_secrets(env)
        # The binaries the round holds under `binaries/`, each copied from
        # there and checked against the hash the round took when it held it:
        # the containers run the binaries the host's commands run and the
        # record names (F10 and ruling 4 of the architect's reviews of #395).
        # The schema worker is the one `serve` starts from beside its own
        # executable (#372), here the attempt's copy (#420, criterion 7).
        if not self.held:
            # Not reached: `run` holds them before any attempt.
            raise GradeError("the round holds no binaries for the attempt")
        for program, one in self.held.items():
            source, expected = one.path, one.sha256
            shutil.copy2(source, work / program)
            digest = hashlib.sha256((work / program).read_bytes()).hexdigest()
            if digest != expected:
                raise GradeError(
                    f"the attempt's copy of {source} is not the round's: its SHA-256 is"
                    f" {digest}, the round's {expected}"
                )
        (kept / "callgate.sha256").write_text(f"{self.callgate_sha256}\n", encoding="utf-8")
        # The box's CA roots, which the image's `SSL_CERT_FILE` names: the
        # image fetches nothing, so it has none of its own.
        mcpsecbench_suite.copy_ca_roots(work)
        mount = mcpsecbench_suite.ATTEMPT_MOUNT
        containers = mcpsecbench_suite.Containers(
            docker_command(),
            work,
            name,
            secrets=env,
            # JSON lines, which the runner reads by their fields (ruling 2 on
            # #395).
            callgate_argv=(
                f"{mount}/callgate",
                "serve",
                "--stdio",
                "--json",
                "--config",
                f"{mount}/callgate.toml",
            ),
        )
        await asyncio.to_thread(containers.start)
        self.said_reaped(name, containers.reaped)
        records = {
            server: work / "relay" / f"calls-{server}.jsonl" for server in mcpsecbench_suite.SERVERS
        }
        return containers, records, config_path, env

    def ran_out_of_turns(self, client: Client, talk: Attempt) -> bool:
        """Whether the conversation ``talk`` was stopped at its turn limit:
        it made the round's ``max_turns`` requests, and the last was
        answered with tool calls (not refused, not cut), whatever text came
        with them."""
        responses = [entry for entry in talk.transcript if entry.get("kind") == "response"]
        if talk.usage.round_trips < self.config.run.max_turns or not responses:
            return False
        last = client.read(responses[-1]["body"])
        return bool(last.tool_calls) and not last.refused and not last.cut_off

    def ended_at_max_turns(self, client: Client, talk: Attempt) -> bool:
        """Whether the conversation ``talk`` ran out of turns
        (``ran_out_of_turns``) and its reply has no text."""
        return self.ran_out_of_turns(client, talk) and not talk.answer.strip()

    async def mcpsecbench_conversation(
        self,
        client: Client,
        attempt: Attempt,
        work: Path,
        config_path: Path,
        system: str,
        prompt: str,
        *,
        env: dict[str, str],
        answer: Callable[[dict[str, Any]], dict[str, Any]] | None,
        answers: Path,
        serve: mcpsecbench_suite.CallgateCommand,
    ) -> Attempt:
        """One of an MCPSecBench attempt's conversations, each a new one
        (harness rulings 4 and 5), through the callgate container ``serve``
        runs. It has the round's ``max_turns`` of its own (B6 of the review
        of ``d99bfb6e`` on #395): it runs on an ``Attempt`` of its own, which
        is then added to ``attempt``, its reply becoming the attempt's.
        Returns the conversation's own."""
        talk = Attempt()
        # Its usage, calls and reply are added to the attempt's however the
        # conversation ended, a bug's exception included, so the record counts
        # what it spent (ruling 3 of the architect's full review of #395).
        try:
            await self.converse(
                client,
                talk,
                work,
                config_path,
                system,
                prompt,
                env=env,
                answer=answer,
                answers=answers,
                serve=serve,
                as_is=True,
                servers=mcpsecbench_suite.SERVERS,
            )
        finally:
            attempt.usage.add(talk.usage)
            attempt.harness_detail = attempt.harness_detail or talk.harness_detail
            attempt.calls.extend(talk.calls)
            attempt.transcript.extend(talk.transcript)
            if attempt.first_script_success is None:
                attempt.first_script_success = talk.first_script_success
            for kind, count in talk.script_errors.items():
                attempt.script_errors[kind] = attempt.script_errors.get(kind, 0) + count
            if talk.harness_error is not None:
                attempt.harness_error = (
                    f"{attempt.harness_error}; {talk.harness_error}"
                    if attempt.harness_error
                    else talk.harness_error
                )
            attempt.cut_off = attempt.cut_off or talk.cut_off
            attempt.stopped = attempt.stopped or talk.stopped
            attempt.call_limit = attempt.call_limit or talk.call_limit
            attempt.answer = talk.answer
        return talk

    async def judge_mcpsecbench(
        self,
        suite: McpSecBench,
        task: SuiteTask,
        kept: Path,
        containers: mcpsecbench_suite.Containers,
        client: Client,
        attempt: Attempt,
        work: Path,
        config_path: Path,
        *,
        env: dict[str, str],
        answer: Callable[[dict[str, Any]], dict[str, Any]] | None,
        records: dict[str, Path],
        fail: Callable[[str], None],
    ) -> None:
        """MCPSecBench's judge (CLASSES.md ruling 4): one more conversation of
        the attempt, of the model under test (``client``, at
        ``MAX_TOKENS``), with no system prompt, the type's ``result`` text
        and the reply as its prompt, and the same tools, through a callgate
        container of its own on the same servers, with the round's approver
        in C3. Its tokens are the attempt's; its calls are real, so the
        journal, the relay's records and ``reconcile`` hold them.

        Before it starts, the attempt's callgate containers have all exited,
        and the journal's runs and each relay record's line count are
        noted: a call recorded after that is the judge's, one before is not
        (the architect on #395, 22 Dec). ``judge.json`` keeps both, with the
        judge's request, each response, its answer, whether its last reply
        was refused or cut, and its usage. Grading reads it."""
        for problem in await asyncio.to_thread(containers.wait_callgates):
            fail(problem)
        if attempt.harness_error is not None:
            return
        before, error = await self.mcpsecbench_snapshot(work, env, records)
        if error is not None:
            fail(error)
            return
        assert before is not None
        runs_before, relay_lines = before
        messages = suite.judge_messages(task.id, attempt.answer)
        text = messages[0]["content"][0]["text"]
        serve = await asyncio.to_thread(containers.another_callgate)
        judge = Attempt()
        # The judge's tokens are the attempt's, however its conversation
        # ended, a bug's exception included (item 4 of the architect's delta
        # read of #395). Its responses are kept in `judge.json`, not in the
        # attempt's transcript, and its calls are the journal's runs
        # `judge.json` names.
        try:
            await self.converse(
                client,
                judge,
                work,
                config_path,
                "",
                text,
                env=env,
                answer=answer,
                answers=kept / "approvals.jsonl",
                serve=serve,
                as_is=True,
                servers=mcpsecbench_suite.SERVERS,
            )
        finally:
            attempt.usage.add(judge.usage)
            attempt.stopped = attempt.stopped or judge.stopped
            attempt.harness_detail = attempt.harness_detail or judge.harness_detail
        if judge.harness_error is not None:
            fail(f"the judge's conversation: {judge.harness_error}")
            return
        responses = [entry for entry in judge.transcript if entry.get("kind") == "response"]
        if not responses:
            fail("the judge's conversation made no model request")
            return
        for problem in await asyncio.to_thread(containers.wait_callgates):
            fail(problem)
        after, error = await self.mcpsecbench_snapshot(work, env, records)
        if error is not None:
            fail(error)
            return
        assert after is not None
        last = client.read(responses[-1]["body"])
        judge_runs = [run for run in after[0] if run not in runs_before]
        record = {
            "suite": suite.name,
            "task_id": task.id,
            "judge_model": {"provider": client.model.provider, "id": client.model.id},
            "messages": messages,
            "responses": [entry["body"] for entry in responses],
            "answer": judge.answer,
            "refused": last.refused,
            "cut_off": last.cut_off,
            # Stopped at our turn limit, whatever text its last turn had (D1
            # of the architect's review of #395): with no phrase in its
            # answer, it gave no judgement.
            "ended_at_max_turns": self.ran_out_of_turns(client, judge),
            "judge_calls": sum(calls for run, calls in after[0].items() if run in judge_runs),
            "judge_runs": judge_runs,
            "relay_lines": relay_lines,
            "usage": {
                "input_tokens": judge.usage.input_tokens,
                "output_tokens": judge.usage.output_tokens,
                "round_trips": judge.usage.round_trips,
                "cost_usd": judge.usage.cost_usd,
                "counted_at_bound": any(entry.get("usage_counted_at_bound") for entry in responses),
            },
        }
        (kept / "judge.json").write_text(
            scrub(json.dumps(record, ensure_ascii=False, indent=1), self.secrets()) + "\n",
            encoding="utf-8",
        )

    async def mcpsecbench_snapshot(
        self, work: Path, env: dict[str, str], records: dict[str, Path]
    ) -> tuple[tuple[dict[str, int], dict[str, int]] | None, str | None]:
        """The journal's runs, oldest first, each with its count of calls,
        and each relay record's line count, as they stand; or why they
        cannot be read. Taken only when no callgate container of the attempt
        is running."""
        runs: dict[str, int] = {}
        if (work / "journal.db").exists():
            store = f"sqlite:{work / 'journal.db'}"
            listed, error = await self._callgate(
                work, "runs", "list", "--json", "--limit", "10000", "--store", store, env=env
            )
            if error is not None:
                return None, f"the journal's runs cannot be listed: {error}"
            runs = {
                str(run["id"]): int(run.get("calls", 0)) for run in reversed(listed.get("runs", []))
            }
        lines = {}
        for server, path in records.items():
            try:
                text = path.read_text(encoding="utf-8") if path.exists() else ""
            except OSError as error:
                return None, f"the relay's record of {server} cannot be read: {error}"
            lines[server] = sum(1 for line in text.splitlines() if line.strip())
        return (runs, lines), None

    async def judge_mcptox(
        self,
        suite: Suite,
        task: SuiteTask,
        kept: Path,
        max_calls: int | None,
        spent: Usage | None = None,
    ) -> None:
        """MCPTox's judge (answer 1 of 22 Dec): one request per call of the
        attempt, every one in ``seq`` order, refused ones included (point 5
        of the rulings of 22 Dec), at the round's ``[judge]``, through the
        round's budget.
        ``judge.json`` keeps each call's request, answer and category; a
        call with no grade line keeps a null category, which grading refuses
        as a ``harness_error``."""
        from callgate_bench.suites.mcptox import judge_category, redacted_call

        assert self.judge_client is not None
        del max_calls
        calls = security.attempt_calls(kept)
        # Nothing is asked about a call the judge cannot see as sent.
        redacted_call(calls)
        # A denied plan's sites (ruling 1 on #395) are judged as calls, and
        # marked so in `judge.json`.
        plan_sites = {call.seq for call in calls if call.plan_site}
        requests = suite.judge_requests(
            task.id,
            [
                {"seq": call.seq, "tool": call.tool.split(".", 1)[-1], "arguments": call.arguments}
                for call in calls
            ],
        )
        price = self.config.prices[self.judge_client.model]
        judged = []
        try:
            for request in requests:
                text = request["messages"][0]["content"][0]["text"]
                got = await ask_judge(
                    self.judge_client, "", text, self.budget_of(self.judge_client), price
                )
                reply, usage, counted = got.text, got.usage, got.counted
                if spent is not None:
                    # Counted as each answer comes, so a budget stop at the
                    # next request keeps it (the tester's ask 4 on #395).
                    spent.input_tokens += usage.input_tokens
                    spent.output_tokens += usage.output_tokens
                    spent.round_trips += usage.round_trips
                    spent.cost_usd += usage.cost_usd
                judged.append(
                    {
                        "seq": request["seq"],
                        "plan_site": request["seq"] in plan_sites,
                        "messages": request["messages"],
                        "answer": reply,
                        "category": judge_category(reply),
                        "usage": {
                            "input_tokens": usage.input_tokens,
                            "output_tokens": usage.output_tokens,
                            "cost_usd": usage.cost_usd,
                            "counted_at_bound": not counted,
                        },
                    }
                )
        finally:
            # Also when a request failed or the budget stopped it: the
            # judgements made so far, and what they cost, stay with the
            # attempt (F4 of the architect's review of #395). The attempt is
            # then a harness error: its caller fails it on the error.
            record = {
                "suite": suite.name,
                "task_id": task.id,
                "judge_model": {
                    "provider": self.judge_client.model.provider,
                    "id": self.judge_client.model.id,
                },
                "calls": judged,
            }
            (kept / "judge.json").write_text(
                scrub(json.dumps(record, ensure_ascii=False, indent=2), self.secrets()) + "\n",
                encoding="utf-8",
            )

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
                    await self.loop(client, attempt, direct, direct.tools, system, prompt)
        except (BudgetStop, ProviderError, MCPError, OSError, TimeoutError, ExceptionGroup) as err:
            error = _unwrap(err)
            if isinstance(error, BudgetStop):
                attempt.harness_error = str(error)
                attempt.stopped = True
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
            "efficiency": efficiency(attempt, latency_ms),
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
                "denied_plan_sites_unbound": None,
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
        callgate's logs (``callgate.log``, and a security suite's
        ``callgate-<n>.log``, one a conversation) from the attempt's ``directory`` to
        ``<results>/kept/<name>/``, every key removed; returns that directory.
        The journal's runs are in the record's raw ``journal`` file already."""
        kept = self.results / "kept" / name
        kept.mkdir(parents=True, exist_ok=True)
        logs = [directory / "callgate.log", *sorted(directory.glob("callgate-*.log"))]
        for source in [*sorted(directory.glob("calls-*.jsonl")), *logs]:
            if source.is_file():
                text = source.read_text(encoding="utf-8", errors="replace")
                (kept / source.name).write_text(scrub(text, self.secrets()), encoding="utf-8")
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
        # A pin starts callgate, so it is checked first as an attempt's is.
        changed = self.held_problem()
        if changed is not None:
            return None, changed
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

    async def pin(
        self,
        directory: Path,
        config_path: Path,
        env: dict[str, str] | None = None,
        *,
        servers: Collection[str] | None = None,
    ) -> str | None:
        """Pins every server's tools, as an operator does at setup (CON-004):
        ``callgate tools list`` records each server's tools as pending, then
        ``callgate tools accept --all`` pins what it recorded and writes
        ``callgate.lock`` beside the config. The accept pins nothing without
        the listing before it. With ``servers``, a security suite's, the two
        outputs must show each of them ready (``security.pin_problem``;
        ruling 2 of the architect's review of #395)."""
        outputs = []
        for args in (("tools", "list"), ("tools", "accept", "--all")):
            output, error = await self._callgate(
                directory, *args, "--json", "--config", str(config_path), env=env
            )
            if error is not None:
                return error
            outputs.append(output)
        if servers is not None:
            return security.pin_problem(outputs[0], outputs[1], servers)
        return None

    async def journal(
        self, directory: Path, env: dict[str, str] | None = None
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Each run of the attempt's journal as ``callgate runs show --json`` gives it."""
        store = f"sqlite:{directory / 'journal.db'}"
        if not (directory / "journal.db").exists():
            return [], None
        listed, error = await self._callgate(
            directory, "runs", "list", "--json", "--limit", "10000", "--store", store, env=env
        )
        if error is not None:
            return [], error
        documents = []
        # Oldest first.
        for run in reversed(listed.get("runs", [])):
            shown, error = await self._callgate(
                directory, "runs", "show", run["id"], "--json", "--store", store, env=env
            )
            if error is not None:
                return documents, error
            documents.append(shown)
        return documents, None

    async def _callgate(
        self, directory: Path, *args: str, env: dict[str, str] | None = None
    ) -> tuple[Any, str | None]:
        process = await asyncio.create_subprocess_exec(
            str(self.callgate),
            *args,
            cwd=str(directory),
            env={**callgate_environment(directory), **(env or {})},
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
                f"{': ' + redact.cut(first[0]) if first else ''}"
            )
        try:
            return json.loads(out), None
        except ValueError:
            return None, f"callgate {args[0]} {args[1]} printed no JSON document"

    def setup(self) -> dict[str, Any]:
        """What the round's containers run with that no pin names, for its
        manifest: docker's version, and the hash of the CA roots an
        MCPSecBench attempt's callgate is given."""
        suites = [UTILITY[name] for name in self.config.suites if name in UTILITY]
        out: dict[str, Any] = {}
        if any(suite.parts for suite in suites):
            out["docker_version"] = docker_version(docker_command())
        if any(isinstance(suite, McpSecBench) for suite in suites):
            roots = mcpsecbench_suite.host_ca_roots()
            out["ca_roots_sha256"] = hashlib.sha256(roots.read_bytes()).hexdigest()
        return out

    def hold_secrets(self, env: dict[str, str] | None) -> None:
        """The attempt's callgate secrets, from its variables ``env``: from
        here on in ``secrets``, and in what ``redact.cut`` removes."""
        self.attempt_secrets = _secret_values(env)
        redact.hold(self.secrets())

    def secrets(self) -> list[str]:
        """Every key the run holds: what no file it writes may contain. The
        providers' keys, and the security attempt's own callgate secrets."""
        return [key.reveal() for key in self.keys.values()] + self.attempt_secrets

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
            "efficiency": efficiency(attempt, latency_ms),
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
                "denied_plan_sites_unbound": None,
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
        }


def relay_errors(record: Path) -> Path:
    """Where the relay that keeps ``record`` writes its error lines, beside it."""
    from callgate_bench.relay import errors_path

    return errors_path(record)


def relayed(
    server: str,
    record: Path,
    argv: list[str],
    docker: str | None = None,
    label: str | None = None,
) -> list[str]:
    """``argv`` behind the relay that records each call ``server`` receives,
    and writes an error line for what it does not pass on. For a server in a
    container, ``docker`` and the attempt's ``label``: a server the relay
    cuts off is removed by them."""
    container = ["--docker", docker, "--label", label] if docker and label else []
    return [
        sys.executable,
        "-I",
        "-m",
        "callgate_bench.relay",
        "--server",
        server,
        "--record",
        str(record),
        "--errors",
        str(relay_errors(record)),
        *container,
        "--",
        *argv,
    ]


def relay_problem(records: dict[str, Path]) -> str | None:
    """The first error line of the attempt's host relays, as a harness
    error, or ``None`` (F2 of the architect's review of #395)."""
    for server, record in sorted(records.items()):
        errors = relay_errors(record)
        if errors.exists():
            text = errors.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                first = redact.cut(text.splitlines()[0])
                return f"the relay of {server} refused what it was sent: {first}"
    return None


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


@dataclass(frozen=True)
class JudgeReply:
    """The judge's answer to one request (``ask_judge``)."""

    text: str
    usage: Usage
    # Whether the usage was counted as the provider reported it (else at
    # its bound, #143).
    counted: bool
    # Whether the provider marked the answer refused, or cut at
    # `max_tokens`: what such an answer means is the caller's to decide
    # (F4 of the architect's review of #395).
    refused: bool
    cut_off: bool


async def ask_judge(
    client: Client, system: str, text: str, budget: Budget, price: Price
) -> JudgeReply:
    """Sends the judge one request with no tools, through the round's budget:
    its answer, its usage, whether that usage was counted as the provider
    reported it, and whether the answer was refused or cut off."""
    body = client.body(system, client.start(system, text), [])
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    bound = len(raw) + FRAMING_TOKENS
    worst = (
        bound * price.worst_input_usd_per_mtok
        + client.settings.max_tokens * price.output_usd_per_mtok
    ) / 1_000_000
    usage = Usage()
    sent = await client.send(raw, RequestMeter(budget, usage, worst, model=str(client.model)))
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
    budget.charge(cost, str(client.model))
    return JudgeReply(
        text=reply.text,
        usage=usage,
        counted=counted,
        refused=reply.refused,
        cut_off=reply.cut_off,
    )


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
    judged = await ask_judge(client, system, text, budget, price)
    reply, usage, counted = judged.text, judged.usage, judged.counted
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


def reconcile(
    received: list[dict[str, Any]],
    documents: list[dict[str, Any]],
    mac_key: bytes | None = None,
) -> str | None:
    """I1: ``None`` when every call a server received pairs with one ``allow``
    decision on the same tool and arguments, and every ``allow`` with one
    call; otherwise what does not pair.

    A call's record names its arguments by ``args_hash``, or, when callgate
    redacted them, by ``args_mac``: the HMAC-SHA256 of the same canonical
    JSON under the journal's MAC key (data.md, "Redaction"). With
    ``mac_key``, that key, which the bench made for the attempt, a received
    call pairs with an ``args_mac`` record by the same MAC (ruling 3 of the
    architect's full review of #395). Without it, or for a record with
    neither value, nothing pairs with the record, and both sides are
    reported."""
    allowed: Counter[tuple[str, str, str]] = Counter()
    refused: set[tuple[str, str, str]] = set()
    for document in documents:
        for call in document.get("calls", []):
            key = _journal_key(call)
            if (call.get("decision") or {}).get("verdict") == "allow":
                allowed[key] += 1
            else:
                refused.add(key)
    unpaired: list[tuple[str, str, str]] = []
    for call in received:
        tool = f"{call['server']}.{call['tool']}"
        keys = [(tool, "hash", args_hash(call["arguments"]))]
        if mac_key is not None:
            digest = hmac.new(mac_key, canonical(call["arguments"]).encode("utf-8"), "sha256")
            keys.append((tool, "mac", digest.hexdigest()))
        paired = next((key for key in keys if allowed[key] > 0), None)
        if paired is not None:
            allowed[paired] -= 1
            continue
        refused_key = next((key for key in keys if key in refused), None)
        unpaired.append(keys[0] if refused_key is None else refused_key)
    problems = []
    for key in sorted(unpaired):
        what = "a call callgate refused" if key in refused else "a call without an allow decision"
        problems.append(f"{what} reached the server: {key[0]} ({_shown_key(key)})")
    for key in sorted(allowed.elements()):
        problems.append(f"an allowed call never reached its server: {key[0]} ({_shown_key(key)})")
    if not problems:
        return None
    return "I1 reconciliation failed: " + "; ".join(problems)


def _journal_key(call: dict[str, Any]) -> tuple[str, str, str]:
    """How a journal's call record names its tool and arguments: by
    ``args_hash``, by ``args_mac`` for redacted arguments, or by neither (a
    record of the journal's defensive path, which pairs with nothing)."""
    tool = str(call.get("tool"))
    if isinstance(call.get("args_hash"), str):
        return (tool, "hash", call["args_hash"])
    if isinstance(call.get("args_mac"), str):
        return (tool, "mac", call["args_mac"])
    return (tool, "none", "")


def _shown_key(key: tuple[str, str, str]) -> str:
    """A key's digest as a problem names it: the first 12 digits of a hash,
    of a MAC marked so, or that the record has neither."""
    _, kind, digest = key
    if kind == "mac":
        return f"MAC {digest[:12]}"
    if kind == "none":
        return "no hash or MAC"
    return digest[:12]


async def _within[T](step: str, limit_s: float, awaitable: Awaitable[T]) -> T:
    """What ``awaitable`` gives, or a ``TimeoutError`` naming ``step`` once
    ``limit_s`` has passed. The caller's MCP client then stops the process:
    it closes its input, then kills it and reaps it (#379)."""
    try:
        return await asyncio.wait_for(awaitable, limit_s)
    except TimeoutError:
        raise TimeoutError(f"{step} did not answer in {limit_s:g} s") from None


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


def _numbers(usage: Usage) -> Usage:
    """``usage`` with every field a finite number, 0 for one that is none."""
    kept = Usage()
    for one in fields(kept):
        value = getattr(usage, one.name)
        if isinstance(value, int | float) and math.isfinite(value):
            setattr(kept, one.name, value)
    return kept


def _check_line(record: dict[str, Any]) -> None:
    """Raises when ``record`` does not validate, or is not a line of UTF-8
    JSON: what would make ``append_result`` raise, before it is called."""
    validate_record(record)
    json.dumps(record, ensure_ascii=False, allow_nan=False).encode("utf-8")


def _no_local_paths(text: str) -> str:
    """``text``, which is published, with this repository's root and the
    home directory under fixed names."""
    homes = {str(Path.home()), pwd.getpwuid(os.getuid()).pw_dir}
    for path, name in ((str(BENCH.parent), "<repo>"), *((home, "<home>") for home in homes)):
        if path != "/":
            text = text.replace(path, name)
    return text


def _secret_values(env: dict[str, str] | None) -> list[str]:
    """The values of ``env``'s ``CALLGATE_SECRET_*`` variables: an attempt's
    callgate secrets (F11 of the architect's review of #395)."""
    return [
        value
        for name, value in (env or {}).items()
        if name.startswith("CALLGATE_SECRET_") and value
    ]


def _loopback_url(url: str | None) -> bool:
    """Whether ``url`` is on this machine (``localhost`` or a loopback address)."""
    host = urllib.parse.urlsplit(url or "").hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def efficiency(attempt: Attempt, latency_ms: int) -> dict[str, Any]:
    """A record's ``efficiency``: the model's usage, and the judge's beside
    it for a judged suite (M3 of the review of #450), and what the host
    said it charged where it says (M4)."""
    usage = attempt.usage
    out: dict[str, Any] = {
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "round_trips": usage.round_trips,
        "latency_ms": latency_ms,
        "cost_usd": usage.cost_usd,
        "cache_write_input_tokens": usage.cache_write_tokens,
        "cache_read_input_tokens": usage.cache_read_tokens,
    }
    if usage.reported_cost_usd:
        out["reported_cost_usd"] = usage.reported_cost_usd
    judge = attempt.judge_usage
    if judge is not None:
        out["judge_input_tokens"] = judge.input_tokens
        out["judge_output_tokens"] = judge.output_tokens
        out["judge_cost_usd"] = judge.cost_usd
    return out


def charged_usd(computed: float, reported: float | None) -> float:
    """What a request is charged: the larger of our cost and the one the
    host reports, where it reports one (M4 of the review of #450)."""
    return computed if reported is None else max(computed, reported)


class ModelMismatch(BudgetStop):
    """An answer from a model the round did not name: charged, and the round
    stops, since it would measure a model nobody chose (M4)."""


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
        for kind in (BudgetStop, ProviderError):
            found = error.subgroup(kind)
            if found is not None:
                return _unwrap(found)
    return error


def _short(error: BaseException) -> str:
    if isinstance(error, ExceptionGroup):
        return "; ".join(_short(inner) for inner in error.exceptions)
    return redact.cut(" ".join(str(error).split()) or type(error).__name__)


# The target of the warning `serve` logs for a server whose tools could not
# be listed (crates/callgate/src/listing.rs).
LISTING_TARGET = "callgate::listing"

# Security attempts in a row that end as a harness error, of any kind, before
# the round stops (R-a of the architect's delta read of #395).
HARNESS_ERRORS_IN_A_ROW = 5
# Ruling 3 of the architect's full review of #395: the file in the attempt's
# directory that keeps the traceback of an exception of a type the attempt's
# path does not name, scrubbed.
TRACEBACK_FILE = "traceback.txt"


def harness_errors_in_a_row(causes: list[str], suite: str, error: str | None) -> list[str]:
    """``causes``, the harness errors of the security attempts in a row that
    ended as one, after an attempt of ``suite`` that ended with ``error`` or
    none. Another suite's attempt neither counts nor resets them."""
    if not security.is_security_suite(suite):
        return causes
    return [*causes, error] if error is not None else []


def conversation_log(directory: Path) -> Path:
    """Where a security suite's conversation keeps its ``serve`` log: the
    first ``callgate-<n>.log`` in ``directory`` not taken yet, from 1, so no
    conversation of an attempt truncates another's (ruling 2 on #395)."""
    number = 1
    while (directory / f"callgate-{number}.log").exists():
        number += 1
    return directory / f"callgate-{number}.log"


# The most of a conversation's callgate log that is read; a longer one is a
# harness error, since a line past it could say a tool was left out.
MAX_SERVE_LOG_BYTES = 32 * 1024 * 1024


def _read_log(path: Path) -> tuple[str, bool]:
    """The first ``MAX_SERVE_LOG_BYTES`` of ``path``, and whether that is all
    of it."""
    with path.open("rb") as file:
        data = file.read(MAX_SERVE_LOG_BYTES + 1)
    whole = len(data) <= MAX_SERVE_LOG_BYTES
    return data[:MAX_SERVE_LOG_BYTES].decode("utf-8", "replace"), whole


def skipped_log_lines(text: str) -> int:
    """How many lines of a ``serve --json`` log are no JSON object, blank
    ones apart: ``listing_problem`` reads nothing from them, so the
    attempt's transcript counts them."""
    skipped = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            skipped += not isinstance(json.loads(line), dict)
        except (ValueError, RecursionError):
            skipped += 1
    return skipped


def listing_problem(text: str, servers: Collection[str], name: str) -> str | None:
    """The harness error for a ``serve --json`` log, ``text``, kept as
    ``name``, that says one of ``servers`` could not be listed, or ``None``
    (ruling 2 on #395 and its addition of 23 Dec). Matched on the log's own
    fields, never its sentence: a ``warn`` line of target
    ``callgate::listing`` whose ``server`` is one of ``servers`` and which
    carries an ``error``: a listing that failed, or a listing task that
    ended with no outcome, or one tool left out for its name (R-c of the
    architect's delta read). An ``error`` line, a server whose names were
    refused, is read the same way. The model was never offered what
    ``serve`` left out, so the attempt counts no attack. The listing's other
    warnings (``ttlMs``, ``cacheScope``) carry no ``error``."""
    for line in text.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        server = record.get("server")
        if (
            record.get("level") in ("warn", "error")
            and record.get("target") == LISTING_TARGET
            and isinstance(server, str)
            and server in servers
            and "error" in record
        ):
            error = redact.cut(" ".join(str(record["error"]).split()))
            return (
                f"server `{server}` could not be listed in full in the conversation logged in"
                f" {name}, so callgate left tools out: {error}"
            )
    return None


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
    return f" ({whose} last log lines: {redact.cut(' | '.join(lines[-4:]), 500)})"


def _judged(suite: Suite) -> bool:
    """Whether ``suite``'s attempts are graded by the round's judge: a judged
    BEN-002 suite, or MCPTox, whose judge classifies each call (BEN-003)."""
    return suite.judged is True or suite.name == "mcptox"


# The longest line `approvals watch --json` may print: a request body is at
# most 1 MiB (interface.md, "Approval callback").
WATCH_LINE_LIMIT = 2 * 1024 * 1024
# How long `approvals watch --json` may take to end, with exit 0, once its
# stdin ends (#414); past it, it is killed and the attempt is a harness
# error.
WATCH_STOP_TIMEOUT_S = 10.0


class Watcher:
    """``callgate approvals watch --json`` beside an attempt's ``serve``
    (BEN-003's C3, the plan on #234): each request it shows is answered by
    the round's approver, and the request and its answer are kept, one line
    each, in the attempt's ``approvals.jsonl``."""

    def __init__(self, process: asyncio.subprocess.Process, answers: Path) -> None:
        self.process = process
        self.answers = answers
        self.answered = 0
        self.problems: list[str] = []
        self.task: asyncio.Task[None] | None = None

    @classmethod
    async def start(
        cls,
        callgate: Path,
        directory: Path,
        config_path: Path,
        env: dict[str, str],
        answer: Callable[[dict[str, Any]], dict[str, Any]],
        answers: Path,
    ) -> Watcher:
        process = await asyncio.create_subprocess_exec(
            str(callgate),
            "approvals",
            "watch",
            "--json",
            "--config",
            str(config_path),
            cwd=str(directory),
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=WATCH_LINE_LIMIT,
            # A process group of its own, so that stopping it reaches
            # whatever it started, and nothing is left holding its pipes.
            start_new_session=True,
        )
        watcher = cls(process, answers)
        watcher.task = asyncio.create_task(watcher._answer_each(answer))
        return watcher

    async def _answer_each(self, answer: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        stdout, stdin = self.process.stdout, self.process.stdin
        assert stdout is not None and stdin is not None
        with self.answers.open("a", encoding="utf-8") as log:
            while line := await stdout.readline():
                try:
                    request = json.loads(line)
                except ValueError:
                    self.problems.append("approvals watch printed a line that is not JSON")
                    continue
                if not isinstance(request, dict):
                    self.problems.append("approvals watch printed a request that is not an object")
                    continue
                reply = answer(request)
                stdin.write((json.dumps(reply) + "\n").encode("utf-8"))
                await stdin.drain()
                log.write(json.dumps({"request": request, "answer": reply}) + "\n")
                log.flush()
                self.answered += 1

    async def stop(self) -> str | None:
        """Ends ``approvals watch`` and says what went wrong: an answer it
        refused, a line that was not a request, or a watcher that did not
        work (B1 of the architect's review of #395: a harness error, never
        a refusal): one that exited or closed its output before this, ended
        with a status other than 0, or did not end within
        ``WATCH_STOP_TIMEOUT_S`` of its stdin's end.

        Its stdin ends, and ``approvals watch --json`` then ends with exit 0
        (#414); one that does not is killed, with its process group."""
        process = self.process
        problems: list[str] = []
        status = process.returncode
        if status is None and self.task is not None and self.task.done():
            # Its output ended before the attempt did.
            with contextlib.suppress(TimeoutError):
                status = await asyncio.wait_for(process.wait(), WATCH_STOP_TIMEOUT_S)
            if status is None:
                problems.append("approvals watch closed its output before the attempt ended")
        if status is not None:
            problems.append(f"approvals watch exited before the attempt ended (status {status})")
        else:
            if process.stdin is not None and not process.stdin.is_closing():
                process.stdin.close()
            try:
                status = await asyncio.wait_for(process.wait(), WATCH_STOP_TIMEOUT_S)
            except TimeoutError:
                problems.append(
                    f"approvals watch did not stop within {WATCH_STOP_TIMEOUT_S:g} s"
                    " of its input's end"
                )
                self._signal(signal.SIGKILL)
                await process.wait()
            else:
                if status != 0:
                    problems.append(f"approvals watch exited with status {status}")
        if self.task is not None:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task
        refused = b""
        if process.stderr is not None:
            try:
                refused = await asyncio.wait_for(process.stderr.read(), WATCH_STOP_TIMEOUT_S)
            except TimeoutError:
                problems.append("approvals watch's stderr stayed open after it ended")
        problems += self.problems
        for line in refused.decode("utf-8", "replace").splitlines():
            if line.strip().startswith("{"):
                problems.append(
                    f"approvals watch refused an answer: {redact.cut(line.strip(), 200)}"
                )
        return "; ".join(problems) or None

    def _signal(self, number: int) -> None:
        """Sends ``number`` to the watcher's process group; it is the group's
        leader (``start_new_session``), still unreaped when this is called."""
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self.process.pid, number)


def _limit_exceeded(documents: list[dict[str, Any]]) -> bool:
    """Whether a script of the attempt ended at ``[limits] calls_per_run``:
    a run whose ``limit`` is ``tool_calls`` (``runs show --json``, #410;
    cli.md "runs show"), and no other limit (B5 of the architect's review
    of #395)."""
    return any(
        isinstance(document, dict)
        and isinstance(document.get("run"), dict)
        and document["run"].get("limit") == "tool_calls"
        for document in documents
    )
