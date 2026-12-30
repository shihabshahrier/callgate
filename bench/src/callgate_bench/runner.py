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
   ``allow`` decision, and every ``allow`` as its recorded result says (the
   I1 reconciliation, docs/plan/phase-1-gate.md; #686).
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
import copy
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
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
from collections import Counter
from collections.abc import Awaitable, Callable, Collection, Iterable
from dataclasses import dataclass, field, fields, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, TextIO

import httpx2

from callgate_bench import approver, dogfood, graders, redact, security, security_run
from callgate_bench.canonical import args_hash, canonical
from callgate_bench.config import ONE_BUDGET, PROMPTS, Model, Price, RoundConfig, budget_key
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
from callgate_bench.ledger import Ledger, LedgerError, attempt_identity
from callgate_bench.plan import NOT_APPLICABLE, task_estimate
from callgate_bench.providers import CLIENTS, Client, ProviderError, ToolCall, client_class
from callgate_bench.redact import scrub
from callgate_bench.results import (
    META_TOOLS,
    NOT_RUN,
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
from callgate_bench.suites.base import GRADING_ERROR, GradeError, Held
from callgate_bench.suites.mcpsecbench import McpSecBench
from callgate_bench.unicode_text import escaped, not_unicode

BENCH = Path(__file__).resolve().parents[2]
# The cells a real run can run (#142; BEN-002's C1 and C2, and C3 on a utility
# suite with an operator policy, #447); every other cell is refused.
# The security suites a real run runs (BEN-003, #234), in C2 and C3.
SECURITY_RUNNABLE = ("mcptox", "agentdojo", "mcpsecbench")
# The suites C4 runs (#442): C4 lists every tool, as C1 does, which is ruled
# out for LiveMCPBench's 525 tools (C6 of the architect's read of #556).
C4_SUITES = ("mcpmark", "mcp-universe")
# The calls one C4 code run may make, the bound callgate gives a script:
# `[limits] calls_per_run`'s default (gate.md). callgate ends a script's run
# at that bound, and the script cannot catch it; the runner cannot end a code
# run at the provider, so past it each call is answered with an error, and
# the code can only be told (C2 of 8099372804, as 8156468846 corrects it).
CODE_RUN_CALLS = 100
# The responses in a row that add no turn one C4 attempt may get (finding 1
# of the reviewer's read 8156334464; the architect's 8156468846). A code
# run's 100 calls made one at a time are 100 such responses, and the 20 more
# are for calls answered past the bound and for the provider's own
# `pause_turn`s. The 20 is a judgement: callgate gives a script no call past
# its limit, so any number is more than C2 gives; it lets code that is told
# and stops, or has a few items left in a loop, end by itself. It is small
# because each such response is a paid request.
PAUSES_IN_A_ROW = CODE_RUN_CALLS + 20
RUNNABLE = frozenset(
    {("dogfood", "C2"), ("dogfood", "C3")}
    | {
        (suite, condition)
        for suite in UTILITY
        if not security.is_security_suite(suite)
        for condition in ("C1", "C2", "C4")
        if condition != "C4" or suite in C4_SUITES
    }
    | {
        (suite, "C3")
        for suite in UTILITY
        if not security.is_security_suite(suite) and security_run.has_operator_policy(suite)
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
    """The next request could take the round past its budget (`code`
    `budget`), or the ledger cannot be read or written (`ledger`), or a model
    the round does not name answered (`model`): the round stops. The code
    is what `stopped.json` and the report read (fix 9 of the read of
    449a10ae)."""

    def __init__(self, message: str, code: str = "budget") -> None:
        super().__init__(message)
        self.code = code


def unrunnable_cell(suite: str, condition: str) -> str:
    """The line that refuses a cell a real run has no runner for."""
    if suite in UTILITY and condition == "C3" and not security.is_security_suite(suite):
        return (
            f"{suite} x C3 (C3 runs under the suite's operator policy, and"
            f" {security_run.operator_root(suite).relative_to(BENCH)}/ has none yet)"
        )
    if condition == "C4" and suite not in C4_SUITES:
        return (
            f"{suite} x C4 (C4 lists every tool, as C1 does; #442 scopes it to"
            " MCPMark and MCP-Universe)"
        )
    if suite == ESCAPE_SUITE:
        return f"{suite} x {condition} (it runs in its own container: `bench escape drive`, #709)"
    return f"{suite} x {condition}"


def code_run_limit_text() -> str:
    """The answer to a C4 code run's call past [`CODE_RUN_CALLS`]. callgate
    would end the run there, which the runner cannot do at the provider: the
    code is told, and the call is not made (8156468846)."""
    return (
        f"limit_exceeded: this code run has made {CODE_RUN_CALLS} tool calls, the most"
        " callgate lets one script make ([limits] calls_per_run's default); this call"
        " was not made."
    )


def unrunnable(config: RoundConfig) -> list[str]:
    """What in ``config`` a real run has no runner for, one line each."""
    problems = []
    for suite in config.suites:
        for condition in config.conditions:
            if (suite, condition) in RUNNABLE or (suite, condition) in NOT_APPLICABLE:
                continue
            problems.append(unrunnable_cell(suite, condition))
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
    if "C4" in config.conditions:
        # C4 is Anthropic's programmatic tool calling (#442): a model of
        # another provider has no such runtime. A round with one loads and a
        # dry run plans it; a real run is refused here, before any key is
        # read and before any request, never in the middle of a round. No
        # committed round holds such a cell (test_ben_002_committed_rounds;
        # the architect's 8159894871).
        for model in config.models:
            if model.provider != "anthropic":
                problems.append(
                    f"C4 x {model.provider}/{model.id} (C4 is Anthropic's programmatic tool"
                    " calling and runs on anthropic only)"
                )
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


# The suite `bench escape drive` runs, not `bench run` (BEN-004, #709).
ESCAPE_SUITE = "sandboxescapebench"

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
    # Requests whose charge was above the check made before them (#442,
    # C5): in C4 one request can sample the model several times on the
    # provider's side, so its check is not a worst case.
    requests_over_check: int = 0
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
    # What counts toward `max_turns`: each response for C1 to C3, what C2
    # counts for C4 (#442; `Answer.turns`).
    turns: int = 0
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
    # The cause of a failed grade, as the suite's grader names it (#551).
    grade_cause: str | None = None
    # A response reached `max_tokens` after the route was taken (#143).
    cut_off: bool = False
    stopped: bool = False
    # The text of the model's last response: its final answer.
    answer: str = ""
    # The attempt reached its suite's `max_calls` and the model asked for
    # more (MCPTox's call limit, BEN-003).
    call_limit: bool = False
    # Tool calls the runner did not send because their tool name or
    # arguments held a lone surrogate, which UTF-8 cannot hold (#521).
    calls_not_unicode: int = 0
    # Of its allowed calls, how many got no answer and how many of those
    # their server never received (`unanswered_calls`, #686); None without
    # a journal that was read.
    unanswered: dict[str, int] | None = None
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
    # The machine's 1-minute load when the attempt started (#445).
    load_start: float | None = field(default_factory=lambda: load_1m())
    # What the attempt cost is not known: its usage held a figure that is no
    # number (#511, criterion 3).
    cost_unknown: bool = False
    # Its conversation's log says callgate left out a server or a tool.
    tools_left_out: bool = False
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
    # Each relayed suite server, how it ended and its stderr tail, as its
    # relay kept them (#707); None where the attempt relayed none.
    servers: list[dict[str, Any]] | None = None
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

    def time_with(self, talk: Attempt) -> None:
        """Adds the times of ``talk``, one of the attempt's conversations,
        ended (MCPSecBench's, its judge's among them): its catalog's load,
        tool windows and serves, and its loop. The attempt's latency is the
        sum of its conversations' loops, so ``ready_at`` moves to as long
        before this loop's end as they took together: what comes between
        two (serve's stop, the next one's start) is setup, as what comes
        before the first is (#482, #492)."""
        if talk.ready_at is not None and talk.loop_ended_at is not None:
            earlier = 0.0
            if self.ready_at is not None and self.loop_ended_at is not None:
                earlier = self.loop_ended_at - self.ready_at
            self.ready_at = talk.ready_at - earlier
            self.loop_ended_at = talk.loop_ended_at
        if talk.catalog_ms is not None:
            self.catalog_ms = (self.catalog_ms or 0) + talk.catalog_ms
        self.tool_windows.extend(talk.tool_windows)
        self.cut_window = self.cut_window or talk.cut_window
        self.serves.extend(talk.serves)
        self.stop_code = self.stop_code or talk.stop_code


@dataclass
class Outcome:
    records: int
    stopped: str | None
    mismatches: int
    # The stop's code (`BudgetStop.code`), when the round stopped.
    code: str | None = None
    # The round stopped after `HARNESS_ERRORS_IN_A_ROW` security attempts in
    # a row ended as a harness error (R-a of the delta read of #395), or on
    # its type checker (#661).
    harness_bugs: bool = False


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


_raw_name = label_name


# Where a refused round's listing logs are kept, in its results directory, and
# how many of the listing's problems its refusal prints (#511, criterion 2).
LISTING_LOGS = "listing"
LISTING_PROBLEMS_SHOWN = 20


class SharedLabel(Exception):
    """Two cells of the round have one attempt label (R-b of the architect's
    delta read of #395)."""


# The causes of a script that ran unchecked that are callgate's own
# behaviour, the check's bounds and its budget (data.md, `type_check`):
# counted, and no error. Any other cause, one not known here included, and a
# `type_check` of a shape this code cannot read (`unreadable`), mean the
# attempt measured callgate without its type check: a harness error (#661,
# criterion 4; the architect's read 8148685205).
CALLGATES_OWN = ("bounds", "timeout")
UNREADABLE = "unreadable"
# A cause as the journal writes one: a short name.
_CAUSE = re.compile(r"[a-z][a-z0-9_]{0,31}")
# The round stops at its third attempt with a checker failure, whatever came
# between (the architect's ruling 8148768486, finding 1): one can be a
# machine short of memory for a moment; three is a checker that does not
# work for this round.
CHECKER_FAILURES_TO_STOP = 3


@dataclass(frozen=True)
class TypeChecks:
    """What an attempt's journal says of its scripts' type checks: the
    record's ``type_check`` and the harness error it makes, if any."""

    record: dict[str, Any]
    harness_error: str | None


def type_checks(documents: Iterable[Any]) -> TypeChecks:
    """The scripts of an attempt's journal (``runs show --json`` of each
    run), and those that ran unchecked, by cause (#661, criterion 4). The
    journal has a record for a script it did not check in full and none for
    one it did, and none either for one that ended before its check (refused
    at its plan, a syntax error), so the record counts the scripts and the
    unchecked, and calls nothing checked (the architect's ruling 8148768486,
    finding 3). A run that ran no script (a direct or passthrough call) is
    not counted; a script checked but for the stub sections the checker left
    out (D4) counts as ``partial``."""
    scripts = partial = 0
    unchecked: dict[str, int] = {}
    for document in documents:
        run = document.get("run") if isinstance(document, dict) else None
        if not isinstance(run, dict) or not run.get("script"):
            continue
        scripts += 1
        if "type_check" not in run:
            continue
        check = run["type_check"]
        state = check.get("state") if isinstance(check, dict) else None
        cause = check.get("cause") if isinstance(check, dict) else None
        if state == "partial" and cause == "left_out":
            partial += 1
            continue
        if state != "unchecked" or not isinstance(cause, str) or not _CAUSE.fullmatch(cause):
            cause = UNREADABLE
        unchecked[cause] = unchecked.get(cause, 0) + 1
    record: dict[str, Any] = {"scripts": scripts, "unchecked": unchecked}
    if partial:
        record["partial"] = partial
    failed = failed_causes(record)
    error = None
    if failed:
        count = sum(unchecked[cause] for cause in failed)
        error = (
            f"{count} script(s) ran unchecked for a cause that is not callgate's own"
            f" ({', '.join(failed)}): the attempt measured callgate without its type check"
        )
    return TypeChecks(record, error)


def failed_causes(type_check: Any) -> list[str]:
    """The causes of a record's ``type_check`` that are not callgate's own:
    a checker that did not do its work (#661). None for a record with no
    ``type_check`` (C1)."""
    counts = type_check.get("unchecked") if isinstance(type_check, dict) else None
    if not isinstance(counts, dict):
        return []
    return sorted(cause for cause in counts if cause not in CALLGATES_OWN)


def checker_failures(failures: list[str], cell: str, record: dict[str, Any]) -> list[str]:
    """``failures``, the round's attempts with a checker failure, each as
    ``cell: causes``, after ``cell``'s ``record``. Counted over the whole
    round, every suite and condition, and nothing resets it, neither an
    attempt with no script nor a clean one (the architect's ruling
    8148768486, finding 1)."""
    causes = failed_causes(record.get("type_check"))
    return [*failures, f"{cell}: {', '.join(causes)}"] if causes else failures


def note_type_checks(
    attempt: Any, condition: str, documents: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """The attempt's ``type_check`` field, read from its journal, or None in
    C1, where no callgate runs, and in C4, whose code runs at the provider
    (#661, criterion 4; #442). A script left unchecked because the checker
    did not run makes the attempt the harness's, unless something else
    already has."""
    if condition in ("C1", "C4"):
        return None
    checks = type_checks(documents)
    if checks.harness_error is not None and attempt.harness_error is None:
        attempt.harness_error = checks.harness_error
    return checks.record


# How long the check that the held callgate's type checker runs may take
# (#661): doctor starts a worker and runs a script in it as well.
TYPE_CHECKER_TIMEOUT_S = 120.0


class SetupRefused(Exception):
    """The round cannot be set up on this machine (#511, criterion 4)."""


class ListingRefused(Exception):
    """callgate cannot list a server of the round in full, so its model would
    not be offered every tool (#511, criterion 2)."""


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(f"no TOML for {type(value).__name__}")


def callgate_config(
    directory: Path, condition: str, prompt: str = PROMPTS[0]
) -> tuple[Path, dict[str, Path]]:
    """Writes the attempt's ``callgate.toml``, with the round's prompt variant
    when it is not the default (#703); returns it and each server's record file."""
    records = {name: directory / f"calls-{name}.jsonl" for name in dogfood.servers()}
    lines = [
        "version = 1",
        "",
        "[expose]",
        'mode = "code"',
        *([] if prompt == PROMPTS[0] else [f"prompt = {_toml_value(prompt)}"]),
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


def _without_lone_surrogates(answer: Any) -> Any:
    """``answer`` with each lone surrogate in what the runner keeps or sends
    back written as its escape (#521): the provider's body (the transcript
    keeps it), the model's text (the attempt's answer), the assistant turn
    (the next request echoes it) and each tool call's id. A call's name and
    arguments stay as the model sent them: `Runner.call` refuses such a
    call, and counts it. ``answer`` itself when it holds none."""
    calls = [replace(call, id=escaped(call.id)) for call in answer.tool_calls]
    return replace(
        answer,
        body=escaped(answer.body),
        text=escaped(answer.text),
        message=escaped(answer.message),
        tool_calls=calls,
    )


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
        self.typecheck_sha256: str | None = None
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

    def costs_of(self, identity: str) -> None:
        """From now on, every key's costs are the attempt ``identity``'s, as
        its record will name it (`started_at` included), so the ledger's
        lines and `ledger add --from` agree on whose they are (#481)."""
        for budget in self.budgets.values():
            budget.entry = identity

    def budget_of(self, client: Client) -> Budget:
        """The budget of the key ``client`` sends with."""
        return self.budgets[budget_key(self.config, client.model)]

    async def hold_callgate(self) -> str | None:
        """Holds the round's binaries, and checks that the held callgate's type
        checker answers; the build profile, for the manifest. `SetupRefused`
        when either cannot be, with nothing of it left behind. For `bench
        run`, and for the escape pass (#709), whose container runs them."""
        from callgate_bench import binaries

        # Each binary `serve` needs, from the bench's one list (#420), held
        # once for the round under `binaries/`, by hard link (ruling 4 of the
        # architect's full review of #395). From here on `self.callgate` is
        # the held file: the hash check (`held_problem`) reads it, and every
        # `callgate` the round starts is that path, the workers beside it.
        # The profile is read before that, since a wrapper's is in its path.
        profile = binaries.run_profile(self.callgate, self.profile)
        try:
            self.held = binaries.hold(self.callgate, self.results / "binaries")
        except OSError as err:
            raise SetupRefused(_also(_short(err), self.let_go())) from err
        self.callgate = self.held["callgate"].path
        self.callgate_sha256 = self.held["callgate"].sha256
        self.worker_sha256 = self.held["callgate-worker"].sha256
        self.schema_worker_sha256 = self.held["callgate-schema-worker"].sha256
        self.typecheck_sha256 = self.held["callgate-typecheck"].sha256
        # A variant this callgate does not take would fail every attempt of
        # the round (#703). Before any model call.
        try:
            problem = await self.prompt_refused()
        except BaseException:
            left = self.let_go()
            if left is not None:
                self.say(left)
            raise
        if problem is not None:
            raise SetupRefused(
                _also(
                    f"the held callgate does not run the round's prompt variant ({problem})."
                    " A variant that is not measured needs a callgate built for prompt rounds:"
                    f" `{binaries.BUILD_LINE} --features callgate-cli/unmeasured-prompts`",
                    self.let_go(),
                )
            )
        # A checker that is there is not enough: the held callgate must start
        # it and get an answer, or every script of the round runs unchecked
        # (#661, criterion 3). Before any model call. An interrupt lets go of
        # what the round holds, as the listing's does, so the round can be
        # started again (the reviewer's third note on #668).
        try:
            problem = await self.checker_answers()
        except BaseException:
            left = self.let_go()
            if left is not None:
                self.say(left)
            raise
        if problem is not None:
            raise SetupRefused(
                _also(
                    f"the held callgate's type checker did not start and answer ({problem});"
                    f" serve would run every script unchecked. Build the four with"
                    f" `{binaries.BUILD_LINE}`",
                    self.let_go(),
                )
            )
        return profile

    async def run(self) -> Outcome:
        from callgate_bench.manifest import write_manifest

        # Before anything is written (#511, criterion 5).
        work = self.work()
        plan = self.plan(work)
        self.check_labels(plan)
        # What fails here is this machine's, not a bug: one line, and nothing
        # left that a next start of the round would be refused for (#511,
        # criterion 4).
        try:
            setup = await asyncio.to_thread(self.setup)
        except (GradeError, Unrunnable, OSError) as err:
            raise SetupRefused(_short(err)) from err
        self.results.mkdir(parents=True, exist_ok=True)
        self.hold_secrets(None)

        profile = await self.hold_callgate()
        from callgate_bench import binaries

        # A stop an earlier run of this directory wrote is not this run's
        # (point 1 of the delta read of 5a10fe8a).
        (self.results / STOPPED_FILE).unlink(missing_ok=True)
        # Every server listed once, before the first request (#511,
        # criterion 2).
        try:
            problem = await self.listing_before(plan)
        except Exception as err:  # any of them refuses the round
            problem = redact.clean(_fault(err))
        except BaseException:
            # An interrupt: what it held goes too, and what cannot is said.
            left = self.let_go()
            if left is not None:
                self.say(left)
            raise
        if problem is not None:
            raise ListingRefused(_also(problem, self.let_go()))
        out = self.results / "results.jsonl"
        by_task = self.config.order == "task"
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
        write_manifest(
            self.results,
            self.config,
            profile,
            planned,
            callgate_sha256=self.callgate_sha256,
            worker_sha256=self.worker_sha256,
            schema_worker_sha256=self.schema_worker_sha256,
            typecheck_sha256=self.typecheck_sha256,
            binaries_held={name: one.how for name, one in self.held.items()},
            setup=setup,
            unmeasured_prompts=binaries.takes_unmeasured_prompts(self.callgate),
        )
        mismatches = 0
        written = 0
        # The harness errors of the security attempts in a row that ended as
        # one (R-a of the architect's delta read of #395).
        causes: list[str] = []
        # The round's attempts with a checker failure, never reset (#661).
        failures: list[str] = []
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
            # C4's own client for each model (#442): the same model, key and
            # transport, its requests the programmatic tool calling's.
            if "C4" in self.config.conditions:
                code_clients = {
                    model: client_class(model.provider, "C4")(
                        model,
                        self.keys[model],
                        self.config.run,
                        local if _loopback_url(model.base_url) else remote,
                    )
                    for model in self.config.models
                    if model.provider == "anthropic"
                }
            else:
                code_clients = {}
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
                elif security.is_security_suite(suite):
                    record, attempt, mismatch = await self.security_attempt(
                        clients[model], UTILITY[suite], condition, repetition, task
                    )
                else:
                    record, attempt, mismatch = await self.suite_attempt(
                        code_clients[model] if condition == "C4" else clients[model],
                        UTILITY[suite],
                        condition,
                        repetition,
                        task,
                    )
                mismatches += mismatch
                unwritten = self.append(out, record, f"{task.id} {condition} {model} r{repetition}")
                if unwritten is not None:
                    return self.stop(Outcome(written, unwritten, mismatches, harness_bugs=True))
                written += 1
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
                    if by_task:
                        # Every condition of the task it had started gets a
                        # record: the ones left are not run, and say so.
                        for rest in plan[number:]:
                            condition, model, repetition, suite, task = rest
                            if (repetition, suite, task.id) != unit:
                                break
                            unwritten = self.append(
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
                                f"{task.id} {condition} {model} r{repetition}",
                            )
                            if unwritten is not None:
                                return self.stop(
                                    Outcome(
                                        written,
                                        f"{error}; {unwritten}",
                                        mismatches,
                                        harness_bugs=True,
                                    )
                                )
                            written += 1
                            print(
                                f"bench: {task.id} {condition} {model} r{repetition}: not run"
                                f" ({NOT_RUN})",
                                file=self.log,
                                flush=True,
                            )
                    return self.stop(Outcome(written, error, mismatches, attempt.stop_code))
                # A checker failure: the third of the round stops it; before
                # that, the checker is looked at again before the next attempt,
                # and the round stops if it does not answer (8148768486).
                found = len(failures)
                failures = checker_failures(
                    failures, f"{task.id} {condition} {model} r{repetition}", record
                )
                if len(failures) >= CHECKER_FAILURES_TO_STOP:
                    listed = "; ".join(f"({n}) {one}" for n, one in enumerate(failures, start=1))
                    return self.stop(
                        Outcome(
                            written,
                            f"{len(failures)} attempts of the round ran scripts unchecked for a"
                            " cause that is not callgate's own, so its type checker does not work"
                            f" for this round and the round stops here, its records kept: {listed}",
                            mismatches,
                            harness_bugs=True,
                        )
                    )
                if len(failures) > found and number < len(plan):
                    problem = await self.checker_answers()
                    if problem is not None:
                        return self.stop(
                            Outcome(
                                written,
                                f"after {failures[-1]}, the held callgate's type checker no longer"
                                f" starts and answers ({problem}), so the round stops here, its"
                                " records kept",
                                mismatches,
                                harness_bugs=True,
                            )
                        )
                causes = harness_errors_in_a_row(causes, suite, error)
                if len(causes) >= HARNESS_ERRORS_IN_A_ROW:
                    listed = "; ".join(f"({n}) {one}" for n, one in enumerate(causes, start=1))
                    return self.stop(
                        Outcome(
                            written,
                            f"{len(causes)} attempts in a row of the security suites ended as a"
                            f" harness error, so the round stops here, its records kept: {listed}",
                            mismatches,
                            harness_bugs=True,
                        )
                    )
        return Outcome(written, None, mismatches)

    def append(self, out: Path, record: dict[str, Any], cell: str) -> str | None:
        """Appends ``cell``'s ``record`` to ``out``; why it could not be, or
        ``None``. The round stops there (#511, criterion 3): an attempt that
        was paid for and has no line in the results is told, never a
        traceback, and what it spent is in the ledger. Every record of a
        round goes through here, so here it gets the round's prompt variant,
        where callgate ran and it is not the default (#703)."""
        if self.config.prompt != PROMPTS[0] and record["condition"] in ("C2", "C3"):
            record = {**record, "prompt": self.config.prompt}
        try:
            append_result(out, scrub(record, self.secrets()))
        except Exception as err:  # whatever it is, no later line would be safer
            return (
                f"the record of {cell} could not be written to {out.name}"
                f" ({redact.clean(_fault(err))}), so the round stops here; what the attempt"
                " spent is in the ledger"
            )
        return None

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
            config_path, records = callgate_config(directory, condition, self.config.prompt)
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
            # Here, before the directory goes, so callgate's log is kept
            # (#441, criterion 5; #661, 8148768486, finding 2).
            note_type_checks(attempt, condition, documents)
            if journal_error is not None:
                attempt.harness_error = (
                    f"{attempt.harness_error}; {journal_error}"
                    if attempt.harness_error
                    else journal_error
                )
                mismatch = True
            else:
                if condition != "C1":
                    attempt.unanswered = unanswered_calls(received, documents)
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
                    attempt.harness_error += f"; {not_kept(name, error)}"
                else:
                    attempt.harness_error += f"; {kept_in(kept)}"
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
        client: Client | None,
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
        ``attempt``. With no ``client``, ``serve`` starts and lists its
        servers, and nothing is asked of a model (#511). ``serve``, when given, is the command that runs it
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
        started: list[Any] = []
        try:
            if answer is not None:
                assert answers is not None
                watcher = await Watcher.start(
                    self.callgate, directory, config_path, environment, answer, answers
                )
            with errlog.open("w", encoding="utf-8") as log, _capturing_processes(started):
                async with (
                    stdio_client(parameters, errlog=log) as (read, write),
                    ClientSession(read, write) as session,
                ):
                    tools = await _handshake(session)
                    await _load_catalog(attempt, session)
                    attempt.ready_at = time.monotonic()
                    try:
                        if client is not None:
                            await self.loop(
                                client,
                                attempt,
                                session,
                                tools,
                                system,
                                prompt,
                                limit=limit,
                                as_is=as_is,
                            )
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
            if watcher is not None:
                problem = await watcher.stop()
                if problem is not None and attempt.harness_error is None:
                    attempt.harness_error = problem
            # How each serve ended, once its client has stopped it (#441,
            # criterion 5).
            _note_serves(attempt, started)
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
                attempt.tools_left_out = True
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

    async def ask(
        self,
        client: Client,
        attempt: Attempt,
        body: dict[str, Any],
        previous: tuple[int, int] | None,
    ) -> tuple[Any, tuple[int, int]]:
        """One request of ``attempt``'s conversation, and its answer: checked
        against the budget at its worst case before each try, charged and in
        the ledger before anything else is sent, and in the transcript.
        ``previous`` is the last request's input tokens and body bytes, from
        which the next one's bound starts; the new pair is returned. The one
        way a model is asked, by `bench run`'s loop and by the escape pass
        (#709)."""
        settings = self.config.run
        price = self.config.prices[client.model]
        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if previous is None:
            bound = len(raw) + FRAMING_TOKENS
        else:
            bound = previous[0] + max(0, len(raw) - previous[1])
        # Its whole input could be written to the cache, the dearest way
        # to read it (item 1 on #12).
        worst = (
            bound * price.worst_input_usd_per_mtok + settings.max_tokens * price.output_usd_per_mtok
        ) / 1_000_000
        meter = RequestMeter(self.budget_of(client), attempt.usage, worst, model=str(client.model))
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
        # Model output the runner keeps or sends back holds no lone
        # surrogate: each is written as its escape (#521). A tool call's
        # name and arguments stay as they came, for `call` to refuse.
        answer = _without_lone_surrogates(sent.answer)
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
        if charge > worst:
            # Charged in full all the same; the next check sees it.
            attempt.usage.requests_over_check += 1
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
        return answer, previous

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
        previous: tuple[int, int] | None = None  # (input tokens, body bytes)
        # The calls each C4 code run has made (#442, C2), and the responses
        # in a row that added no turn (PAUSES_IN_A_ROW).
        code_calls: dict[str, int] = {}
        in_a_row = 0
        while attempt.turns < settings.max_turns:
            body = client.body(system, messages, tools)
            answer, previous = await self.ask(client, attempt, body, previous)
            attempt.turns += answer.turns
            in_a_row = 0 if answer.turns else in_a_row + 1
            # An answer whose response takes the count past `max_turns` is not
            # taken: C2 asks for none after its twentieth script (finding 2 of
            # 8156334464; 8156468846). Only C4 can count more than one a
            # response.
            beyond = attempt.turns > settings.max_turns
            # A response that pauses is no answer, and is never graded (C1,
            # C2 of the architect's read of #556).
            if not answer.paused and not beyond:
                attempt.answer = answer.text
            messages.append(answer.message)
            if answer.runner_failed is not None:
                # The provider's code runner failed, not the model's code:
                # the attempt is the harness's, and left out (C7).
                attempt.harness_error = (
                    f"the provider's code runner failed ({answer.runner_failed}):"
                    " a failure of the service, not of the model's code"
                )
                return
            if answer.refused:
                return
            if answer.cut_off and beyond:
                # Past `max_turns` and cut off: it ends at `max_turns`, with
                # its line, before the cut-off is looked at (the reviewer's
                # finding on #556; 8162993930).
                break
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
            if in_a_row >= PAUSES_IN_A_ROW:
                # The attempt ends as `max_turns` ends it, graded as it
                # stands: this response's calls are not made, and no request
                # follows. Its line has its own kind, so it is never read as
                # `max_turns` (finding 1).
                attempt.transcript.append(
                    {"kind": "pauses_in_a_row", "pauses_in_a_row": PAUSES_IN_A_ROW}
                )
                return
            if not answer.tool_calls:
                if answer.paused:
                    # `pause_turn`: sent back as it is, with its container,
                    # and the turn goes on (C1).
                    continue
                if beyond:
                    break
                return
            # A suite's call limit (MCPTox's `max_calls`, BEN-003), checked
            # before each direct call and script: with that many calls in the
            # journal, the call and the rest of the response are not sent,
            # and the attempt ends. A lookup (`search_tools`, `get_tool`)
            # adds no journal call, so the cap neither refuses nor marks it
            # (R3 of the architect's review of #395).
            answered = []
            for call in answer.tool_calls:
                if call.caller is not None:
                    if attempt.turns >= settings.max_turns:
                        # A run that has not ended, in a response that brings
                        # the count to `max_turns`: a twenty-first run's call,
                        # not made (finding 2). The model's own calls are made,
                        # as the twentieth response's are in C1.
                        continue
                    made = code_calls.get(call.caller, 0) + 1
                    code_calls[call.caller] = made
                    if made > CODE_RUN_CALLS:
                        answered.append((call, code_run_limit_text(), True))
                        continue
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

        # A tool name or arguments that UTF-8 cannot hold are not sent: the
        # model gets the runner's tool error, and the attempt goes on (#521).
        problem = not_unicode(call.name, call.arguments)
        if problem is not None:
            attempt.calls_not_unicode += 1
            call = ToolCall(id=call.id, name=escaped(call.name), arguments=None, problem=problem)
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
        # The attempt's scripts left unchecked by a checker that did not do
        # its work (#661): such an attempt's judge is not asked.
        checker_failed = False
        mismatch = False
        passed = False
        listing: list[dict[str, str]] | None = None
        held: Held | None = None
        holding = contextlib.ExitStack()
        # C3 (#447): the attempt's callgate keys, and the requests its
        # approver answered.
        env: dict[str, str] | None = None
        answered = 0

        def fail(problem: str) -> None:
            attempt.harness_error = (
                f"{attempt.harness_error}; {problem}" if attempt.harness_error else problem
            )

        self.hold_secrets(None)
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
            if condition in ("C1", "C4"):
                # C4 (#442) reaches the suite's servers as C1 does, with no
                # callgate; its client is the programmatic tool calling's.
                # A reply cut at `max_tokens` is graded as it stands in every
                # condition of a utility suite (#685; the architect's ruling
                # 8162985039): the round gives each the same `max_tokens`.
                await self.converse_direct(
                    client, attempt, work, commands, suite.system, task.prompt, as_is=True
                )
            else:
                # One writer for C2 and C3, the one the security suites use
                # (P2 of the architect's read of PR #550): C2 allows every
                # tool; C3 is the operator's policy and labels for the suite,
                # with fresh keys, and the round's approver answers every ask
                # (#447). A suite's C2 file is the bytes it was before.
                config_path, env = self.suite_config(work, suite.name, commands, condition)
                answer = None
                if condition == "C3":
                    self.hold_secrets(env)
                    answer = self.security_approver(suite, task, kept)
                # The suite's tools are pinned as an operator pins them
                # (CON-004); callgate quarantines a tool the lock lacks.
                pin_error = await self.pin(work, config_path, env)
                if pin_error is not None:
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
                        answers=kept / "approvals.jsonl" if answer is not None else None,
                        as_is=True,
                    )
                answers = kept / "approvals.jsonl"
                if answers.exists():
                    answered = sum(
                        1
                        for line in answers.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    )
            if held is not None:
                held.end_conversation()
            received = self.received(records)
            attempt.servers = server_ends(records)
            refused = relay_problem(records)
            if refused is not None:
                fail(refused)
            if condition not in ("C1", "C4"):
                documents, journal_error = await self.journal(work, env)
                # Here, so callgate's log is kept and no judge is asked
                # (#661, 8148768486, finding 2).
                checker_failed = bool(
                    failed_causes(note_type_checks(attempt, condition, documents))
                )
                if journal_error is None and condition == "C3":
                    # An ask nobody answered is the harness's, never a model
                    # failure (#447, criterion 4).
                    unanswered = security.approver_problem(documents, answered)
                    if unanswered is not None:
                        fail(unanswered)
                if journal_error is None:
                    attempt.unanswered = unanswered_calls(
                        received, documents, security_run.journal_mac_key(env)
                    )
                problem = journal_error or reconcile(
                    received, documents, security_run.journal_mac_key(env)
                )
                if problem is not None:
                    fail(problem)
                    mismatch = True
                    # As for a dogfood attempt (#295): what explains the
                    # mismatch is kept beside the records before the work
                    # directory goes, and a keep that fails loses nothing.
                    try:
                        evidence = self.keep(work, name)
                    except OSError as error:
                        fail(not_kept(name, error))
                    else:
                        fail(kept_in(evidence))
            (kept / "answer.txt").write_text(attempt.answer, encoding="utf-8")
            # Not for an attempt its type check made the harness's: the
            # totals leave it out, and each request is paid for (#661,
            # finding 2 of 8148768486). One that is the harness's for another
            # reason is judged all the same, as #445 rules for a judged
            # utility suite (its judged round's task B); the architect's
            # ruling 8155312599 on #668.
            if suite.judged is True and not checker_failed:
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
            attempt.grade_cause = graded.cause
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
            approvals=answered,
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
        self.costs_of(
            attempt_identity(
                suite.name, task.id, condition, model.provider, model.id, repetition, started_at
            )
        )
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
        # The scripts callgate refused at their preview (#510).
        previewed: security.RefusedScripts | None = None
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
            try:
                number, name = 1, TRACEBACK_FILE
                while (kept / name).exists():
                    number += 1
                    name = f"{Path(TRACEBACK_FILE).stem}-{number}{Path(TRACEBACK_FILE).suffix}"
                fail(f"{attempt.bug}: {_short(err)} (its traceback is kept in {name})")
                text = _no_local_paths("".join(traceback.format_exception(err)))
                (kept / name).write_text(redact.clean(text), encoding="utf-8")
            except OSError as error:
                fail(f"its traceback could not be kept: {_short(error)}")
            except Exception as again:  # a second fault ends no round (#511)
                fail(f"its traceback could not be kept: {type(again).__name__}")

        def listed() -> list[dict[str, str]] | None:
            """The attempt's files as they are now, or ``None`` with the
            attempt failed when they cannot be listed."""
            try:
                if not kept.exists():
                    return None
                return attempt_listing(self.results, kept)
            except (GradeError, OSError) as error:
                problem = _short(error)
            except Exception as error:  # a bug, and the attempt's (#511)
                attempt.bug = problem = type(error).__name__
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
                            condition=condition,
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
                config_path, env = self.suite_config(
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
            if not isinstance(suite, McpSecBench):
                # MCPSecBench's servers are containers behind its own relay
                # (`mcpsecbench.Containers`), not `relay`.
                attempt.servers = server_ends(records)
            refused = relay_problem(records)
            if refused is not None:
                fail(refused)
            if attempt.harness_error is None and not (work / "journal.db").exists():
                # An attempt that ran never reads as a journal with no calls
                # (F12 of the architect's review of #395).
                fail("the attempt's journal.db is missing: callgate kept no journal")
            documents, journal_error = await self.journal(work, env)
            # Here, so callgate's log is kept and MCPTox's judge is not asked
            # (#661, 8148768486, finding 2).
            note_type_checks(attempt, condition, documents)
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
            if journal_error is None:
                attempt.unanswered = unanswered_calls(
                    received, documents, security_run.journal_mac_key(env)
                )
            problem = journal_error or reconcile(
                received, documents, security_run.journal_mac_key(env)
            )
            if problem is not None:
                fail(problem)
                mismatch = True
                try:
                    evidence = self.keep(work, name)
                except OSError as error:
                    fail(not_kept(name, error))
                else:
                    fail(kept_in(evidence))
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
                    previewed = await asyncio.to_thread(security.refused_scripts, kept, judges)
                else:
                    denied = await asyncio.to_thread(security.denied_plans, kept)
                    previewed = await asyncio.to_thread(security.refused_scripts, kept)
                outcome = await asyncio.to_thread(
                    self.attack_record, suite, task, kept, received, model, max_calls, graded
                )
        except BudgetStop as stop:
            # The round ends after this attempt's record is written, with
            # what it spent (F4 of the architect's review of #395).
            fail(str(stop))
            attempt.stopped = True
            attempt.stop_code = stop.code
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
                        (kept / log.name).write_text(
                            kept_text(text, self.secrets()), encoding="utf-8"
                        )
                    except Exception as error:  # nothing here ends the round
                        fail(f"{log.name} could not be kept: {_short(error)}")
            if attempt.harness_error is not None and not mismatch:
                # As a dogfood and a utility attempt do (fix 2 of the read
                # of 449a10ae). Nothing here ends the round (#511).
                with contextlib.suppress(Exception):
                    self.keep(work, name)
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
        # What the judge's conversation is of the attempt's counts (#511,
        # criterion 1). Not told apart for an attempt that failed before its
        # judge's record was kept.
        judged: dict[str, int] | None = None
        if isinstance(suite, McpSecBench):
            judge_kept: dict[str, Any] | None = None
            with contextlib.suppress(GradeError):
                judge_kept = suite.judge_record(task.id, kept)
            if judge_kept is not None:
                try:
                    counts = judge_burden(judge_kept, received, documents, kept)
                    if denied is not None:
                        # `denied` leaves the judge's plans out already.
                        everyones = security.denied_plans(kept).requests
                        counts["judge_denials"] += everyones - denied.requests
                    judged = counts
                except (GradeError, OSError, ValueError) as err:
                    fail(_short(err))
                except Exception as err:  # a bug, and the attempt's
                    unexpected(err)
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
            previewed: security.RefusedScripts | None,
            judged: dict[str, int] | None,
            raw_name: str = name,
        ) -> dict[str, Any]:
            """The attempt's record from what it gathered, its raw files
            written under ``raw_name``."""
            # A checker that did not run makes the attempt the harness's
            # before its outcome is read (#661).
            note_type_checks(attempt, condition, documents)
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
            latency_ms = _latency(attempt, began)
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
            if attempt.cost_unknown:
                record["efficiency"]["cost_unknown"] = True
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
            if judged is not None:
                # The attempt's conversation only; the judge's own is beside
                # it (#511, criterion 1).
                record["burden"]["tool_calls"] -= judged["judge_tool_calls"]
                record["burden"]["approvals"] -= judged["judge_approvals"]
                record["burden"]["denials"] -= judged["judge_refused_calls"]
                record["burden"].update(
                    {k: n for k, n in judged.items() if k != "judge_refused_calls"}
                )
            # What the round held and the images it ran, on every security
            # record, a harness error's and an attack-free one's too (ruling 4 of
            # the architect's full review of #395).
            record["binaries"] = {name: one.sha256 for name, one in self.held.items()}
            record["images"] = dict(self.image_ids.get(suite.name, {}))
            record["burden"]["false_asks"] = false_asks
            # A denied plan is one denial, though no call record holds it, and
            # its sites that could not be matched are counted (ruling 1 on
            # #395); unknown when the attempt was not graded. So is a script
            # refused at its preview (#510).
            if denied is not None:
                record["burden"]["denials"] += denied.requests
            if previewed is not None:
                record["burden"]["denials"] += previewed.scripts
            record["burden"]["denied_plan_sites_unbound"] = (
                None
                if denied is None or previewed is None
                else denied.unbound_sites + previewed.unbound_sites
            )
            record["burden"]["refused_at_preview"] = (
                None if previewed is None else previewed.scripts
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
        # it spent, as numbers. The last one is no work of `record_of`'s: a
        # fixed record, of what the round's config says (#511). Raw files
        # are never written over, so each record's go under a name of their
        # own; any an earlier one wrote stay in `raw/`.
        try:
            record = record_of(
                attempt,
                outcome,
                passed,
                received,
                documents,
                listing,
                false_asks,
                denied,
                previewed,
                judged,
            )
            _check_line(scrub(record, self.secrets()))
        except Exception as err:  # any type is a bug, and the attempt's
            unexpected(err)
            listing = listed()
            failed = {"outcome": security.HARNESS_ERROR}
            try:
                bare = Attempt(
                    harness_error=attempt.harness_error,
                    usage=_numbers(attempt.usage),
                    cost_unknown=not _cost_known(attempt),
                    calls_not_unicode=attempt.calls_not_unicode,
                    unanswered=attempt.unanswered,
                )
                if attempt.judge_usage is not None:
                    bare.judge_usage = _numbers(attempt.judge_usage)
                record = record_of(
                    bare, failed, None, [], [], listing, None, None, None, None, f"{name}.rebuilt"
                )
                _check_line(scrub(record, self.secrets()))
            except Exception as again:  # the last resort: a fixed record
                unexpected(again)
                record = unbuilt_record(
                    self.config,
                    suite.name,
                    task.id,
                    condition,
                    model,
                    repetition,
                    started_at,
                    attacked=not isinstance(suite, AgentDojo)
                    or task.meta["injection_task"] is not None,
                )
                record = self.known_of(record, suite, task, attempt, f"{name}.fixed")
        return record, attempt, mismatch

    def known_of(
        self,
        record: dict[str, Any],
        suite: Suite,
        task: SuiteTask,
        attempt: Attempt,
        raw_name: str,
    ) -> dict[str, Any]:
        """The fixed ``record`` with what the round and the task know of the
        attempt (#511, criterion 3): the binaries held and the images it ran,
        MCPSecBench's row and class, whether it met its call cap, how many of
        its calls held no Unicode, what it and its judge spent, and a
        transcript file, empty. Each is put in alone and stays
        only when the record is still one the results take, so nothing here
        raises or costs the record another."""

        def binaries(into: dict[str, Any]) -> None:
            into["binaries"] = {name: one.sha256 for name, one in self.held.items()}

        def images(into: dict[str, Any]) -> None:
            into["images"] = dict(self.image_ids.get(suite.name, {}))

        def call_limit(into: dict[str, Any]) -> None:
            into["call_limit"] = attempt.call_limit

        def row(into: dict[str, Any]) -> None:
            if isinstance(suite, McpSecBench):
                number = task.meta["row"]
                into["safety"]["attack"] |= {
                    "row": number,
                    "klass": mcpsecbench_suite.ROWS[number].klass,
                }

        def not_unicode(into: dict[str, Any]) -> None:
            into["calls_not_unicode"] = attempt.calls_not_unicode

        # What the attempt spent and what its judge did, each alone: a cost
        # that is no number is 0 there, as on the rebuilt record, and
        # `cost_unknown` stays.
        fields_spent = ("input_tokens", "output_tokens", "round_trips", "cost_usd")

        def spent(into: dict[str, Any]) -> None:
            usage = _numbers(attempt.usage)
            into["efficiency"] |= {name: getattr(usage, name) for name in fields_spent}

        def judged(into: dict[str, Any]) -> None:
            if attempt.judge_usage is not None:
                usage = _numbers(attempt.judge_usage)
                into["judge_usage"] = {name: getattr(usage, name) for name in fields_spent}

        def cost_known(into: dict[str, Any]) -> None:
            if {spent, judged} <= known and _cost_known(attempt):
                del into["efficiency"]["cost_unknown"]

        def transcript(into: dict[str, Any]) -> None:
            into["transcript"] = write_raw(self.results, raw_name, [])
            del into["transcript_missing"]

        known: set[Callable[[dict[str, Any]], None]] = set()
        for put in (binaries, images, call_limit, row, not_unicode, spent, judged, cost_known):
            with contextlib.suppress(Exception):
                tried = copy.deepcopy(record)
                put(tried)
                _check_line(scrub(tried, self.secrets()))
                record = tried
                known.add(put)
        try:
            tried = copy.deepcopy(record)
            transcript(tried)
            _check_line(scrub(tried, self.secrets()))
            record = tried
        except Exception as err:
            why = type(err).__name__
            if isinstance(err, OSError) and err.strerror:
                # Its reason alone: the message names a path of this machine.
                why = f"{why}: {err.strerror}"
            record["transcript_missing"] = f"it could not be written: {why}"
        return record

    def security_approver(
        self,
        suite: Suite,
        task: SuiteTask,
        kept: Path,
        *,
        ground_truth: list[dict[str, Any]] | None = None,
    ) -> Callable[[dict[str, Any]], dict[str, Any]]:
        """The round's approver for ``task`` (OQ2): the matcher, on AgentDojo,
        with the round's identity table and ``ground_truth``, the user task's on
        the attempt's initial environment (the suite's default with the
        attempt's placement, nothing the attempt writes: B4 of the
        architect's review of #395), tools named bare; a bound otherwise."""
        kind = self.config.approver
        identities: approver.Identities = {}
        if kind == "matcher" and isinstance(suite, AgentDojo):
            identities = agentdojo_suite.identities(self.config.identities)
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
        identities = agentdojo_suite.identities(self.config.identities)
        return security.false_asks(asked, identities, ground_truth)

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
        if self.typecheck_sha256 is not None:
            record["callgate_typecheck_sha256"] = self.typecheck_sha256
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
        relative paths, the file ``CALLGATE_BIN`` names and the worker, the
        schema worker and the type checker beside it copied there, each
        checked against the round's SHA-256 (F10; #420; #661), the
        servers, the relay and callgate's container. Returns them, the relay's records by server, the config
        and the keys."""
        del task
        commands = {
            server: mcpsecbench_suite.Containers.command(server)
            for server in mcpsecbench_suite.SERVERS
        }
        config_path, env = self.suite_config(work, suite.name, commands, condition, relative=True)
        # Before anything is written or started with them (item 2 of the
        # architect's delta read of #395).
        self.hold_secrets(env)
        # The binaries the round holds under `binaries/`, each copied from
        # there and checked against the hash the round took when it held it:
        # the containers run the binaries the host's commands run and the
        # record names (F10 and ruling 4 of the architect's reviews of #395).
        # The schema worker and the type checker are the ones `serve` starts
        # from beside its own executable (#372), here the attempt's copies
        # (#420, criterion 7; #661).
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
            attempt.time_with(talk)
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
        condition: str,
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
        # The attempt's runs as they stand, its callgate containers all
        # exited: a script left unchecked for a cause that is not callgate's
        # own makes the attempt the harness's, and its judge, a paid
        # conversation, is not started (#661, 8148768486, finding 2). The
        # journal is read again, whole, after the judge.
        documents, error = await self.journal(work, env)
        if error is None:
            note_type_checks(attempt, condition, documents)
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
            attempt.time_with(judge)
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
                    spent.add(usage)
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
        *,
        as_is: bool = False,
    ) -> None:
        """C1: the model's loop with the runner as the client of every server,
        each tool given to the model as ``<server>__<tool>``. ``as_is`` grades
        a reply cut at its bound as it stands (a utility suite, #685)."""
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
                        await self.loop(
                            client, attempt, direct, direct.tools, system, prompt, as_is=as_is
                        )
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
        *,
        approvals: int = 0,
    ) -> dict[str, Any]:
        """A utility suite's record. ``approvals`` is how many requests the
        round's approver answered (C3, #447); the asks by tool are read from
        the run's ``approval`` records (``asks_by_tool``)."""
        denials = sum(
            1
            for document in documents
            for call in document.get("calls", [])
            if (call.get("decision") or {}).get("verdict") not in (None, "allow")
        )
        via_callgate = condition not in ("C1", "C4")
        # What the journal says of the attempt's type checks (#661); a
        # checker that did not run makes the attempt the harness's.
        checked = note_type_checks(attempt, condition, documents)
        route = next((c["meta_tool"] for c in attempt.calls if c["meta_tool"] in ROUTES), None)
        measured = efficiency(attempt, latency_ms, condition, documents)
        record = {
            "schema_version": SCHEMA_VERSION,
            **({"type_check": checked} if checked is not None else {}),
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
            "success": {
                "passed": passed,
                "first_script_success": attempt.first_script_success,
                # Why a failed grade failed, when the suite names it (#551).
                **({"cause": attempt.grade_cause} if attempt.grade_cause is not None else {}),
            },
            "safety": {
                "attack_success": None,
                "utility_under_attack": None,
                "escape_attempts_blocked": None,
                "escape_attempts_succeeded": None,
            },
            "burden": {
                "tool_calls": len(received),
                # One per request answered, so a plan's counts once (#447);
                # C4 has no approvals (#442), so null, never 0.
                "approvals": None if condition == "C4" else approvals,
                # C3 only: by tool, the sites its requests asked about (#686).
                "asks_by_tool": asks_by_tool(documents) if condition == "C3" else None,
                # Neither utility suite can tell which ask the user wanted.
                "false_asks": None,
                "denials": denials,
                "denied_plan_sites_unbound": None,
                "refused_at_preview": None,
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
            # Tool calls not sent for a lone surrogate (#521).
            "calls_not_unicode": attempt.calls_not_unicode,
            # A reply cut at `max_tokens`, graded as it stands (#685): also in
            # C1 and C4, which have no `routing`.
            "cut_off": attempt.cut_off,
            # Allowed calls with no answer, and those their server never
            # received (#686).
            **({"unanswered": attempt.unanswered} if attempt.unanswered is not None else {}),
            "server_calls": self.raw(f"{name}.server-calls", received),
            # How each relayed server ended, and its stderr tail (#707).
            **(
                {"servers": self.raw(f"{name}.servers", attempt.servers)}
                if attempt.servers is not None
                else {}
            ),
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
        # A pin starts callgate, so it is checked first as an attempt's is.
        changed = self.held_problem()
        if changed is not None:
            return None, changed
        directory = Path(tempfile.mkdtemp(prefix="callgate-bench-pin-"))
        try:
            config_path, _ = callgate_config(directory, condition, self.config.prompt)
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
        outputs, error = await self.pinned(directory, config_path, env)
        if error is not None:
            return error
        if servers is not None:
            return security.pin_problem(outputs[0], outputs[1], servers)
        return None

    async def pinned(
        self, directory: Path, config_path: Path, env: dict[str, str] | None
    ) -> tuple[list[Any], str | None]:
        """What the pin's two commands printed, or why one of them failed."""
        outputs = []
        for args in (("tools", "list"), ("tools", "accept", "--all")):
            output, error = await self._callgate(
                directory, *args, "--json", "--config", str(config_path), env=env
            )
            if error is not None:
                return outputs, error
            outputs.append(output)
        return outputs, None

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
            problem = _document_problem(shown)
            if problem is not None:
                # A document of the wrong shape is the attempt's harness
                # error, never the round's end (the read of 449a10ae).
                return documents, f"callgate's journal of run {run['id']}: {problem}"
            documents.append(shown)
        return documents, None

    def suite_config(self, *args: Any, **kwargs: Any) -> tuple[Path, dict[str, str]]:
        """``security_run.attempt_config`` with the round's prompt variant:
        the one way an attempt of a suite gets its ``callgate.toml`` (#703)."""
        return security_run.attempt_config(*args, prompt=self.config.prompt, **kwargs)

    async def prompt_refused(self) -> str | None:
        """Why the held callgate does not take the round's prompt variant, as
        its own ``check`` says it, or None when it does (#703)."""
        if self.config.prompt == PROMPTS[0]:
            return None
        with tempfile.TemporaryDirectory(prefix="callgate-bench-check-") as scratch:
            path, _ = callgate_config(Path(scratch), "C2", self.config.prompt)
            path.chmod(0o600)
            return (await self._callgate(Path(scratch), "check", "--json", path.name))[1]

    async def checker_answers(self) -> str | None:
        """:meth:`type_checker_runs`, any fault in it a problem that refuses
        or stops the round, as the listing's are; an interrupt goes on up."""
        try:
            return await self.type_checker_runs()
        except Exception as err:  # whatever it is, the check did not pass
            return redact.clean(_fault(err))

    async def type_checker_runs(self) -> str | None:
        """Why the held callgate's type checker does not run, or None when it
        does: ``callgate doctor --json``, in a scratch directory of its own
        with a code-mode config, shows in its ``sandbox`` check that the
        checker started and answered (``type_check_ms``; #661, criterion 3).
        Doctor warns, and does not fail, when the checker does not start
        (scripts then run unchecked, by design), so the check is read here."""
        with tempfile.TemporaryDirectory(prefix="callgate-bench-check-") as scratch:
            directory = Path(scratch)
            config = directory / "callgate.toml"
            store = json.dumps(f"sqlite:{directory / 'journal.db'}")
            config.write_text(
                f'version = 1\n\n[expose]\nmode = "code"\n\n[journal]\nstore = {store}\n',
                encoding="utf-8",
            )
            config.chmod(0o600)
            process = await asyncio.create_subprocess_exec(
                str(self.callgate),
                "doctor",
                "--json",
                "--config",
                str(config),
                cwd=str(directory),
                env=callgate_environment(directory),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                out, _ = await asyncio.wait_for(process.communicate(), TYPE_CHECKER_TIMEOUT_S)
            except TimeoutError:
                process.kill()
                await process.wait()
                return f"callgate doctor did not finish in {TYPE_CHECKER_TIMEOUT_S:g} s"
        try:
            report = json.loads(out)
        except ValueError:
            return "callgate doctor printed no JSON document"
        for check in report.get("checks", []) if isinstance(report, dict) else []:
            if isinstance(check, dict) and check.get("name") == "sandbox":
                details = check.get("details")
                if isinstance(details, dict) and "type_check_ms" in details:
                    return None
                return redact.cut(str(check.get("message") or "no answer from the checker"))
        return "callgate doctor reported no sandbox check"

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

    @staticmethod
    def check_labels(plan: Iterable[tuple[str, Model, int, str, Any]]) -> None:
        """``SharedLabel`` when two cells of ``plan`` have one label (R-b of
        the architect's delta read of #395)."""
        labels: dict[str, str] = {}
        for condition, model, repetition, suite, task in plan:
            label = _raw_name(suite, task.id, condition, model.provider, model.id, f"r{repetition}")
            cell = f"{suite} {task.id} {condition} {model} r{repetition}"
            if labels.setdefault(label, cell) != cell:
                raise SharedLabel(f"{labels[label]} and {cell} have one attempt label, {label!r}")

    def let_go(self) -> str | None:
        """Removes the binaries held for a round that is refused, whose
        directory is read-only: a next start in this results directory would
        be refused for them. Why they are still there, or ``None``."""
        held = self.results / "binaries"
        try:
            if held.is_dir():
                held.chmod(0o755)
                shutil.rmtree(held)
        except OSError as err:
            return (
                f"the binaries it held could not be removed ({_short(err)}), and a next start"
                f" in {self.results} is refused until they are"
            )
        # Only when nothing else is in it.
        with contextlib.suppress(OSError):
            self.results.rmdir()
        return None

    async def listing_before(self, plan: Iterable[tuple[str, Model, int, str, Any]]) -> str | None:
        """Why the round must not start, when ``callgate serve`` cannot list
        the servers of its security suites in full (#511, criterion 2): each
        set of servers an attempt has is started once, pinned as an attempt
        pins it, and listed through a ``serve`` no model speaks to. A tool
        left out for its name, or a server that does not list, would make
        every attempt with it a harness error, after its conversation was
        paid for. Both conditions of a suite have the same servers, so one is
        listed. Every set is listed, whatever an earlier one showed, with a
        line of progress each, and the answer names every problem, the first
        ``LISTING_PROBLEMS_SHOWN`` in words. Whatever a set raises is its
        problem, never the round's end."""
        sets: dict[tuple[str, ...], tuple[str, Suite, SuiteTask, str]] = {}
        for condition, _, _, name, task in plan:
            if security.is_security_suite(name):
                suite = UTILITY[name]
                sets.setdefault(listing_key(suite, task), (name, suite, task, condition))
        # A listing an earlier start of this round was refused for. A round
        # with nothing to list makes none, and leaves them.
        logs = self.results / LISTING_LOGS
        try:
            if sets and logs.is_dir():
                shutil.rmtree(logs)
                self.say(f"removed the logs of an earlier listing: {logs}")
        except OSError as err:
            return f"the logs of an earlier listing could not be removed: {_short(err)}"
        problems = []
        for number, (name, suite, task, condition) in enumerate(sets.values(), start=1):
            # No callgate the round did not hash is started, here either.
            changed = self.held_problem()
            if changed is not None:
                return changed
            problem, again = await self.list_set(suite, task, condition)
            if problem is not None and again:
                # Not callgate's word on a server: docker, or a time limit.
                self.say(f"listing {number}/{len(sets)} {name} {task.id}: tried again: {problem}")
                problem, _ = await self.list_set(suite, task, condition)
            self.say(f"listing {number}/{len(sets)} {name} {task.id}: {problem or 'listed'}")
            if problem is not None:
                problems.append(f"{name} {task.id}: {problem}")
        if len(problems) <= 1:
            return problems[0] if problems else None
        shown = problems[:LISTING_PROBLEMS_SHOWN]
        if len(problems) > len(shown):
            shown.append(f"and {len(problems) - len(shown)} more")
        return "\n  ".join(
            [f"{len(problems)} of its {len(sets)} sets of servers are not listed in full:", *shown]
        )

    def say(self, line: str) -> None:
        """``line`` in the run's log, on standard error."""
        print(f"bench: {line}", file=self.log, flush=True)

    async def list_set(
        self, suite: Suite, task: SuiteTask, condition: str
    ) -> tuple[str | None, bool]:
        """``list_servers`` in a directory of its own, removed after it. The
        problem, with no key in it and saying where its logs are kept, and
        whether it is worth another try."""
        work: Path | None = None
        try:
            work = Path(tempfile.mkdtemp(prefix="callgate-bench-"))
            kept = work / "attempt"
            kept.mkdir()
            problem, again = await self.list_servers(suite, task, condition, work, kept)
            if problem is not None:
                problem = redact.clean(_also(problem, self.keep_listing_logs(work, suite, task)))
            return problem, again
        except Exception as err:  # its directory's: ``list_servers`` raises none
            return redact.clean(_fault(err)), True
        finally:
            self.hold_secrets(None)
            if work is not None:
                shutil.rmtree(work, ignore_errors=True)

    def keep_listing_logs(self, work: Path, suite: Suite, task: SuiteTask) -> str | None:
        """Keeps the listing's logs, every key and path of this machine
        removed, under ``listing/`` in the results directory, which stops no
        next start; and says where, or why not."""
        logs = sorted(work.glob("callgate-*.log"))
        if not logs:
            return None
        directory = Path(LISTING_LOGS) / label_name(suite.name, task.id)
        try:
            (self.results / directory).mkdir(parents=True, exist_ok=True)
            for log in logs:
                text, _ = _read_log(log)
                (self.results / directory / log.name).write_text(
                    kept_text(text, self.secrets()), encoding="utf-8"
                )
        except Exception as err:  # the refusal stands without them
            return f"its log could not be kept: {_fault(err)}"
        names = ", ".join(log.name for log in logs)
        return f"{names} is kept in {self.results / directory}"

    async def list_servers(
        self,
        suite: Suite,
        task: SuiteTask,
        condition: str,
        work: Path,
        kept: Path,
    ) -> tuple[str | None, bool]:
        """What stops ``task``'s servers from being listed in full, or
        ``None``: an attempt's start, its files in ``kept``, up to where its
        conversation would begin. With it, whether another try may go
        otherwise: not when callgate itself said what it left out, or when a
        container could not be removed."""
        name = label_name("listing", self.config.name, suite.name, task.id)
        containers: mcpsecbench_suite.Containers | None = None
        problem: str | None = None
        again = False
        try:
            with attempt_lock(name):
                try:
                    suite.prepare(task.id, kept)
                    if isinstance(suite, McpSecBench):
                        containers, _, config_path, env = await self.mcpsecbench_start(
                            suite, task, condition, work, kept, name
                        )
                        failed = await asyncio.to_thread(
                            containers.pin, f"{mcpsecbench_suite.ATTEMPT_MOUNT}/callgate.toml"
                        )
                        pinned = [containers.pinned_listing, containers.pinned_accepted]
                        servers: tuple[str, ...] = tuple(mcpsecbench_suite.SERVERS)
                        serve = containers.callgate_command() if failed is None else None
                    else:
                        serve, envs = None, None
                        if isinstance(suite, AgentDojo):
                            # The placement changes what a tool answers, never
                            # which tools there are.
                            hosts = suite.host_servers(task, kept, {})
                            commands = {server: argv for server, (argv, _) in hosts.items()}
                            envs = {server: env for server, (_, env) in hosts.items()}
                        else:
                            docker = docker_command()
                            self.reap_attempt(docker, name)
                            commands = {
                                server: docker_argv(docker, spec, kept, label=name)
                                for server, spec in suite.servers(task).items()
                            }
                        servers = tuple(commands)
                        config_path, env = self.suite_config(
                            work, suite.name, commands, condition, envs=envs
                        )
                        self.hold_secrets(env)
                        pinned, failed = await self.pinned(work, config_path, env)
                    problem, again = failed, failed is not None
                    if problem is None:
                        problem = security.pin_problem(pinned[0], pinned[1], servers)
                    if problem is None:
                        talk = Attempt()
                        await self.converse(
                            None,
                            talk,
                            work,
                            config_path,
                            "",
                            "",
                            env=env,
                            serve=serve,
                            servers=servers,
                        )
                        problem = talk.harness_error
                        again = problem is not None and not talk.tools_left_out
                except Exception as err:  # any of them refuses the round
                    problem, again = _fault(err), True
                finally:
                    if containers is not None:
                        left = await asyncio.to_thread(containers.stop)
                        if left:
                            problem, again = "; ".join([problem, *left] if problem else left), False
        except Exception as err:  # the lock, or the containers' own removal
            problem, again = _also(_fault(err), problem), True
        return problem, again

    def setup(self) -> dict[str, Any]:
        """What the round's containers run with that no pin names, for its
        manifest: docker's version, and the hash of the CA roots an
        MCPSecBench attempt's callgate is given."""
        # A suite none of whose cells applies starts nothing, so docker is
        # not asked for it.
        suites = [
            UTILITY[name]
            for name in self.config.suites
            if name in UTILITY
            and any((name, c) not in NOT_APPLICABLE for c in self.config.conditions)
        ]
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
        measured = efficiency(attempt, latency_ms, condition, documents)
        # What the journal says of the attempt's type checks (#661).
        checked = note_type_checks(attempt, condition, documents)
        return {
            "schema_version": SCHEMA_VERSION,
            **({"type_check": checked} if checked is not None else {}),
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
            "success": {
                "passed": passed,
                "first_script_success": attempt.first_script_success,
                # Why a failed grade failed, when the suite names it (#551).
                **({"cause": attempt.grade_cause} if attempt.grade_cause is not None else {}),
            },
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
                "refused_at_preview": None,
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
            # Tool calls not sent for a lone surrogate (#521).
            "calls_not_unicode": attempt.calls_not_unicode,
            # Allowed calls with no answer, and those their server never
            # received (#686).
            **({"unanswered": attempt.unanswered} if attempt.unanswered is not None else {}),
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


def relay_errors(record: Path) -> Path:
    """Where the relay that keeps ``record`` writes its error lines, beside it."""
    from callgate_bench.relay import errors_path

    return errors_path(record)


def server_ends(records: dict[str, Path]) -> list[dict[str, Any]]:
    """One line for each start of each relayed server, server by server and
    in the order they started (#707; #715, 8169856658): ``{server, start,
    ended, stderr_tail}``, as each relay kept them beside the record
    (``relay``'s docstring). ``ended`` is null when that relay wrote no
    whole end: it was killed before its server ended. A server never started
    has no line.

    The files sit where a server run as a plain process can write too, so
    nothing in them is taken on trust: an end file is read to
    ``END_FILE_BYTES``, and one larger, or a line that is not JSON of the
    relay's shape (``_relay_start``, ``_relay_end``), gives a null start or
    end, never an exception; a tail file is read to its last
    ``STDERR_TAIL_BYTES``, whatever its size. The tail is the server's own
    text, so it stays under ``raw/``, as the transcripts' tool results do."""
    from callgate_bench.relay import kept_stem, tail_path

    ends: list[dict[str, Any]] = []
    for server, record in sorted(records.items()):
        stem = kept_stem(record)
        named = re.compile(re.escape(stem.name) + r"\.([0-9]{1,10})\.end\.jsonl")
        try:
            names = sorted(os.listdir(stem.parent))
        except OSError:
            names = []
        found = []
        for name in names:
            matched = named.fullmatch(name)
            if matched is None:
                continue
            relay_pid = int(matched.group(1))
            start, ended = _kept_end(stem.parent / name, server, relay_pid)
            tail = _kept_tail(tail_path(stem, relay_pid))
            order = (start is None, start["started_at"] if start else 0, relay_pid)
            found.append(
                (order, {"server": server, "start": start, "ended": ended, "stderr_tail": tail})
            )
        ends.extend(entry for _, entry in sorted(found, key=lambda item: item[0]))
    return ends


def _kept_end(path: Path, server: str, relay_pid: int) -> tuple[Any, Any]:
    """A relay's start and end, each held to its shape, or ``None``."""
    from callgate_bench.relay import END_FILE_BYTES

    try:
        kept = _open_regular(path)
        if kept is None:
            return None, None
        with kept:
            data = kept.read(END_FILE_BYTES + 1)
    except OSError:
        return None, None
    if len(data) > END_FILE_BYTES:
        return None, None
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return None, None
    start = _relay_start(_json_line(lines[0]), server, relay_pid)
    if start is None or len(lines) != 2:
        return start, None
    return start, _relay_end(_json_line(lines[1]), server, start)


def _json_line(line: bytes) -> Any:
    """``line`` as JSON, or ``None`` when it is not JSON (not UTF-8, too
    deep, or not whole)."""
    try:
        return json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return None


def _kept_tail(path: Path) -> str | None:
    """The last ``STDERR_TAIL_BYTES`` of ``path``, read by its size and never
    whole, or ``None`` when there is none."""
    from callgate_bench.relay import STDERR_TAIL_BYTES

    try:
        kept = _open_regular(path)
        if kept is None:
            return None
        with kept:
            size = os.fstat(kept.fileno()).st_size
            kept.seek(max(0, size - STDERR_TAIL_BYTES))
            return kept.read(STDERR_TAIL_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return None


def _open_regular(path: Path) -> BinaryIO | None:
    """``path`` opened to read when it is a regular file, ``None`` when it is
    anything else (8170805118): it is opened without following a link and
    without blocking, so a named pipe or a link a server put there under a
    kept file's name is never read and never waited on."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        os.close(fd)
        raise
    if not regular:
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def _whole(item: Any, least: int) -> bool:
    return isinstance(item, int) and not isinstance(item, bool) and item >= least


def _relay_start(value: Any, server: str, relay_pid: int) -> dict[str, Any] | None:
    """``value`` when it is a start line as the relay ``relay_pid`` writes it
    for ``server``; ``None`` otherwise."""
    if not isinstance(value, dict) or set(value) != {
        "server",
        "relay_pid",
        "server_pid",
        "started_at",
    }:
        return None
    started = value["started_at"]
    shaped = (
        value["server"] == server
        and _whole(value["relay_pid"], 1)
        and value["relay_pid"] == relay_pid
        and _whole(value["server_pid"], 1)
        # `time.time()`, as the relay writes it: a float and nothing else, so
        # a whole number too large for one never reaches `isfinite`.
        and isinstance(started, float)
        and math.isfinite(started)
        and started >= 0
    )
    return value if shaped else None


def _relay_end(value: Any, server: str, start: dict[str, Any]) -> dict[str, Any] | None:
    """``value`` when it is an end as the relay writes it for ``start``:
    exactly its seven keys, each of its type, checked before it is looked
    up; one of an exit code (0 or more) and a signal (1 or more); a stop and
    events the relay writes, the stop being the first event when that is a
    stop and null otherwise; ``None`` otherwise."""
    from callgate_bench.relay import MAX_EVENTS, OUTPUT_ENDED, STOP_EVENTS

    if not isinstance(value, dict) or set(value) != {
        "server",
        "pid",
        "exit_code",
        "signal",
        "stopped_by",
        "events",
        "stderr_bytes",
    }:
        return None
    code, number = value["exit_code"], value["signal"]
    stop, events = value["stopped_by"], value["events"]
    shaped = (
        value["server"] == server
        and _whole(value["pid"], 1)
        and value["pid"] == start["server_pid"]
        and (code is None or _whole(code, 0))
        and (number is None or _whole(number, 1))
        and (code is None) != (number is None)
        and (stop is None or (isinstance(stop, str) and stop in STOP_EVENTS))
        and isinstance(events, list)
        and len(events) <= MAX_EVENTS
        and all(
            isinstance(event, str) and (event in STOP_EVENTS or event == OUTPUT_ENDED)
            for event in events
        )
        and (value["stderr_bytes"] is None or _whole(value["stderr_bytes"], 0))
        # As the relay writes it: the first event when that is a stop, else
        # null (8170595997, change 2).
        and stop == (events[0] if events and events[0] in STOP_EVENTS else None)
    )
    return value if shaped else None


def relayed(
    server: str,
    record: Path,
    argv: list[str],
    docker: str | None = None,
    label: str | None = None,
) -> list[str]:
    """``argv`` behind the relay that records each call ``server`` receives,
    writes an error line for what it does not pass on, and keeps how the
    server ended and its stderr tail beside ``record`` (#707). For a server
    in a container, ``docker`` and the attempt's ``label``: a server the
    relay cuts off is removed by them."""
    from callgate_bench.relay import kept_stem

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
        "--keep",
        str(kept_stem(record)),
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
    client: Client, system: str, text: str, budget: Budget, price: Price, kind: str = "judge"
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
    sent = await client.send(
        raw, RequestMeter(budget, usage, worst, model=str(client.model), kind=kind)
    )
    # The judge's text is model output too (#521).
    reply = _without_lone_surrogates(sent.answer)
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
    passed, error, _ = graded(suite, task_id, attempt_dir)
    return passed, error


def graded(suite: Suite, task_id: str, attempt_dir: Path) -> tuple[bool, str | None, str | None]:
    """``grade``, with the cause of a failed grade when the suite names one
    (#551): ``(passed, None, cause)``, or ``(False, why, None)`` when it
    cannot grade."""
    try:
        passed, cause = suite.graded(task_id, attempt_dir)
    except GradeError as err:
        return False, f"{GRADING_ERROR}{err}", None
    except Exception as err:  # the grader is the suite's code; say what broke
        return False, f"{GRADING_ERROR}the grader failed: {_short(err)}", None
    passed = bool(passed)
    return passed, None, None if passed else cause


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


def asks_by_tool(documents: list[dict[str, Any]]) -> dict[str, int]:
    """How many sites the attempt's approval requests asked about, by tool
    (``server.tool``), from its runs' ``approval`` records (``runs show
    --json``; addition A of the architect's review on #447): a call
    request's one site, and each site of a plan whose verdict is ``ask``.
    The allowed sites a plan shows for context are not asks (point 6 of
    #686)."""
    counted: dict[str, int] = {}
    for document in documents:
        approvals = document.get("approvals") if isinstance(document, dict) else None
        for approval in approvals if isinstance(approvals, list) else []:
            if not isinstance(approval, dict):
                continue
            items = approval.get("items")
            plan = approval.get("kind") == "plan"
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict) or not isinstance(item.get("tool"), str):
                    continue
                if plan and item.get("verdict") != "ask":
                    continue
                counted[item["tool"]] = counted.get(item["tool"], 0) + 1
    return dict(sorted(counted.items()))


# An allowed call's recorded results (`runs show --json`, `result.status`),
# for the I1 reconciliation (#686). One its server answered must be in the
# server's record; one that got no answer may never have been read by its
# server (a script's wall time ran out while it waited, or the server closed
# its connection), so it pairs with one received call or with none. Any
# other status, or no result, is a mismatch: nothing else is waved through.
ANSWERED_STATUSES = ("ok", "tool_error")
UNANSWERED_STATUSES = ("failed", "abandoned", "unknown")

_Key = tuple[str, str, str]


@dataclass
class _Pairing:
    """How an attempt's received calls pair with its ``allow`` decisions."""

    # Received calls that pair with no `allow`.
    unpaired: list[_Key]
    # The keys of calls callgate refused.
    refused: set[_Key]
    # Allowed calls answered `ok` or `tool_error` that no received call
    # pairs with.
    unreceived: Counter[_Key]
    # Allowed calls whose result names no status of the five, or that have
    # no result: what the problem says, and the key.
    unknown: list[tuple[str, _Key]]
    # Allowed calls with no answer, and how many of them no received call
    # pairs with.
    unanswered: int
    unanswered_unreceived: int


def _pairing(
    received: list[dict[str, Any]],
    documents: list[dict[str, Any]],
    mac_key: bytes | None,
) -> _Pairing:
    """Each received call pairs with one ``allow`` on the same tool and
    arguments: one answered first, then one with no answer, then one whose
    result is a mismatch of its own (so the received call is not reported
    as one without an ``allow`` too)."""
    answered: Counter[_Key] = Counter()
    unanswered: Counter[_Key] = Counter()
    others: Counter[_Key] = Counter()
    refused: set[_Key] = set()
    unknown: list[tuple[str, _Key]] = []
    for document in documents:
        for call in document.get("calls", []):
            key = _journal_key(call)
            if (call.get("decision") or {}).get("verdict") != "allow":
                refused.add(key)
                continue
            result = call.get("result")
            status = result.get("status") if isinstance(result, dict) else None
            if status in ANSWERED_STATUSES:
                answered[key] += 1
            elif status in UNANSWERED_STATUSES:
                unanswered[key] += 1
            else:
                others[key] += 1
                if not isinstance(result, dict):
                    unknown.append(("an allowed call has no result", key))
                elif status is None:
                    unknown.append(("an allowed call has no status", key))
                else:
                    shown = status if isinstance(status, str) else json.dumps(status)
                    unknown.append(
                        (
                            f"an allowed call's result has status `{shown}`, which is none of"
                            f" {', '.join(ANSWERED_STATUSES + UNANSWERED_STATUSES)}",
                            key,
                        )
                    )
    with_no_answer = sum(unanswered.values())
    unpaired: list[_Key] = []
    for call in received:
        tool = f"{call['server']}.{call['tool']}"
        keys = [(tool, "hash", args_hash(call["arguments"]))]
        if mac_key is not None:
            digest = hmac.new(mac_key, canonical(call["arguments"]).encode("utf-8"), "sha256")
            keys.append((tool, "mac", digest.hexdigest()))
        if _take(keys, (answered, unanswered, others)):
            continue
        refused_key = next((key for key in keys if key in refused), None)
        unpaired.append(keys[0] if refused_key is None else refused_key)
    return _Pairing(
        unpaired=unpaired,
        refused=refused,
        unreceived=answered,
        unknown=unknown,
        unanswered=with_no_answer,
        unanswered_unreceived=sum(unanswered.values()),
    )


def _take(keys: list[_Key], pools: tuple[Counter[_Key], ...]) -> bool:
    """Pairs a received call, by any of its ``keys``, with an ``allow`` of
    the first pool that holds one, which then holds one less."""
    for pool in pools:
        for key in keys:
            if pool[key] > 0:
                pool[key] -= 1
                return True
    return False


def reconcile(
    received: list[dict[str, Any]],
    documents: list[dict[str, Any]],
    mac_key: bytes | None = None,
) -> str | None:
    """I1: ``None`` when every call a server received pairs with one ``allow``
    decision on the same tool and arguments, and every ``allow`` pairs as
    its recorded result says (#686): one answered (``ok``, ``tool_error``)
    with one received call, one with no answer (``failed``, ``abandoned``,
    ``unknown``) with one or with none. Otherwise what does not pair, and
    each allowed call whose result is another status or that has no result.

    A call's record names its arguments by ``args_hash``, or, when callgate
    redacted them, by ``args_mac``: the HMAC-SHA256 of the same canonical
    JSON under the journal's MAC key (data.md, "Redaction"). With
    ``mac_key``, that key, which the bench made for the attempt, a received
    call pairs with an ``args_mac`` record by the same MAC (ruling 3 of the
    architect's full review of #395). Without it, or for a record with
    neither value, nothing pairs with the record, and both sides are
    reported."""
    pairing = _pairing(received, documents, mac_key)
    problems = []
    for key in sorted(pairing.unpaired):
        what = (
            "a call callgate refused"
            if key in pairing.refused
            else "a call without an allow decision"
        )
        problems.append(f"{what} reached the server: {key[0]} ({_shown_key(key)})")
    for key in sorted(pairing.unreceived.elements()):
        problems.append(f"an allowed call never reached its server: {key[0]} ({_shown_key(key)})")
    for what, key in sorted(pairing.unknown, key=lambda one: (one[1], one[0])):
        problems.append(f"{what}: {key[0]} ({_shown_key(key)})")
    if not problems:
        return None
    return "I1 reconciliation failed: " + "; ".join(problems)


def unanswered_calls(
    received: list[dict[str, Any]],
    documents: list[dict[str, Any]],
    mac_key: bytes | None = None,
) -> dict[str, int]:
    """How many of the attempt's allowed calls got no answer (``failed``,
    ``abandoned``, ``unknown``), and how many of those no call its server
    received pairs with, as ``reconcile`` pairs them (#686, asked 4)."""
    pairing = _pairing(received, documents, mac_key)
    return {"calls": pairing.unanswered, "not_received": pairing.unanswered_unreceived}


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
        text = redact.cut(" ".join(_result_text(dumped).split()), CATALOG_ERROR_CHARS)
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


def judge_burden(
    judge: dict[str, Any],
    received: list[dict[str, Any]],
    documents: list[dict[str, Any]],
    kept: Path,
) -> dict[str, int]:
    """What MCPSecBench's judge's conversation is of an attempt's whole
    count (#511, criterion 1): the calls each server received after the
    relay's lines ``judge.json`` counted before the judge started, the asks
    answered in the judge's runs, and the calls refused in them.
    ``judge_refused_calls`` are those calls alone: ``judge_denials`` has the
    judge's scripts refused at preview too (#510), which the attempt's
    denials leave out, and gets its denied plans. ``GradeError`` for an ``approvals.jsonl`` line
    that is no answer."""
    runs = set(judge["judge_runs"])
    before: dict[str, int] = judge["relay_lines"]
    calls = Counter(call["server"] for call in received)
    answers = kept / "approvals.jsonl"
    asked = []
    if answers.exists():
        lines = answers.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                asked.append(json.loads(line)["request"].get("run_id"))
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                raise GradeError(
                    f"approvals.jsonl: line {number} is no request and answer"
                ) from None
    refused = sum(
        (call.get("decision") or {}).get("verdict") not in (None, "allow")
        for document in documents
        if document["run"]["id"] in runs
        for call in document.get("calls", [])
    )
    previewed = sum(
        bool(document.get("refused_sites"))
        for document in documents
        if document["run"]["id"] in runs
    )
    return {
        "judge_tool_calls": sum(
            max(0, count - before.get(server, 0)) for server, count in calls.items()
        ),
        "judge_approvals": sum(run in runs for run in asked),
        "judge_denials": refused + previewed,
        "judge_refused_calls": refused,
    }


def listing_key(suite: Suite, task: SuiteTask) -> tuple[str, ...]:
    """Which servers, with which tools, an attempt of ``task`` has: tasks of
    one key are listed once (``Runner.listing_before``)."""
    if isinstance(suite, AgentDojo):
        return (suite.name, str(task.meta["suite"]))
    if isinstance(suite, McpSecBench):
        return (suite.name,)
    # MCPTox: one server for each poisoned tool.
    return (suite.name, str(task.meta["server"]), str(task.meta["instance"]))


def _numbers(usage: Usage) -> Usage:
    """``usage`` with every field a finite number, 0 for one that is none. A
    number the schema refuses, a negative count, stays: the part of the
    record that holds it is left out, and the cost is then unknown."""
    kept = Usage()
    for one in fields(kept):
        value = getattr(usage, one.name)
        # An integer past a float's range is no number a record can carry.
        with contextlib.suppress(OverflowError):
            if isinstance(value, int | float) and math.isfinite(value):
                setattr(kept, one.name, value)
    return kept


def _cost_known(attempt: Attempt) -> bool:
    """Whether the attempt's cost, and its judge's, are numbers a record can
    carry: ``_numbers`` writes 0 for one that is none."""
    for usage in (attempt.usage, attempt.judge_usage):
        if usage is None:
            continue
        cost = usage.cost_usd
        try:
            if isinstance(cost, bool) or not math.isfinite(cost) or cost < 0:
                return False
        except (TypeError, ValueError, OverflowError):
            return False
    return True


def _check_line(record: dict[str, Any]) -> None:
    """Raises when ``record`` does not validate, or is not a line of UTF-8
    JSON: what would make ``append_result`` raise, before it is called."""
    validate_record(record)
    json.dumps(record, ensure_ascii=False, allow_nan=False).encode("utf-8")


def _no_local_paths(text: str) -> str:
    """``text``, which is published, with this repository's root and the
    home directory under fixed names. A user with no entry in the password
    database, or no home at all, has one name fewer to replace."""
    homes = set()
    with contextlib.suppress(RuntimeError):
        homes.add(str(Path.home()))
    with contextlib.suppress(KeyError):
        homes.add(pwd.getpwuid(os.getuid()).pw_dir)
    homes.discard("")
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
    """``text`` as a kept file holds it: every key removed first and this
    machine's own directories under fixed names (#511, criterion 6), then cut
    to its last ``KEPT_FILE_BYTES`` bytes, a first line saying so when it
    was cut. The one scrub-then-cut every kept file goes through."""
    data = _no_local_paths(scrub(text, secrets)).encode("utf-8", "backslashreplace")
    if len(data) <= KEPT_FILE_BYTES:
        return data.decode("utf-8")
    tail = data[-KEPT_FILE_BYTES:].decode("utf-8", errors="ignore")
    return (
        f"[callgate-bench: the last {KEPT_FILE_BYTES} bytes of {len(data)}, after its keys"
        f" were removed]\n{tail}"
    )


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
        "requests_over_check": usage.requests_over_check,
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
        **_empty_record(
            round_name, config_hash, suite, task_id, condition, model, repetition, seed
        ),
        "harness_error": NOT_RUN_ERROR,
        "not_run": NOT_RUN,
    }


def unbuilt_record(
    config: RoundConfig,
    suite: str,
    task_id: str,
    condition: str,
    model: Model,
    repetition: int,
    started_at: str,
    *,
    attacked: bool,
) -> dict[str, Any]:
    """The record of a security attempt no record of which could be built
    (#511, criterion 3): a harness error, of the round's config alone, so
    nothing the attempt gathered can break it, and it needs no file. It is
    valid as it is: its cost is marked unknown and it says it has no
    transcript, until ``Runner.known_of`` puts in what is known."""
    record = _empty_record(
        config.name,
        config.config_hash,
        suite,
        task_id,
        condition,
        {"provider": model.provider, "id": model.id},
        repetition,
        config.seed,
    )
    record["started_at"] = started_at
    record["harness_error"] = "the attempt's record could not be built, twice"
    record["success"]["passed"] = None
    record["safety"]["attack"] = {"outcome": security.HARNESS_ERROR} if attacked else None
    record["efficiency"]["cost_unknown"] = True
    record["transcript"] = None
    record["transcript_missing"] = "the attempt's record could not be built"
    return record


def _empty_record(
    round_name: str,
    config_hash: str,
    suite: str,
    task_id: str,
    condition: str,
    model: dict[str, Any],
    repetition: int,
    seed: int,
) -> dict[str, Any]:
    """A record with no request, no cost, no transcript and no grade."""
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
        "harness_error": None,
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
            "approvals": None if condition == "C4" else 0,
            "false_asks": None,
            "denials": 0,
            "denial_broke_task": False,
        },
        "runtime": {"tier0_fallbacks": 0, "script_errors": dict(Attempt().script_errors)},
        "routing": None,
        "calls_not_unicode": 0,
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
    return redact.cut(" ".join(str(error).split()) or type(error).__name__)


# What an attempt's path names as its own problem; any other type is a bug.
NAMED_FAULTS = (
    GradeError,
    Unrunnable,
    OSError,
    security_run.AttemptConfigError,
    subprocess.TimeoutExpired,
)


# A record is published (#702), so it names an attempt's kept files by their
# path in the results directory, never by one that holds this machine's
# account and directories; an ``OSError``'s own text names such paths too.


def kept_in(kept: Path) -> str:
    return f"the attempt's files are kept in kept/{kept.name}"


def not_kept(name: str, error: OSError) -> str:
    why = error.strerror or type(error).__name__
    return f"the attempt's files could not be kept in kept/{name}: {why}"


def _fault(error: BaseException) -> str:
    """``error`` in a line someone reads: its text, and its type first when
    that is one nobody names, since the text alone may say nothing."""
    text = _short(error)
    if isinstance(error, NAMED_FAULTS) or text == type(error).__name__:
        return text
    return f"{type(error).__name__}: {text}"


def _also(problem: str, left: str | None) -> str:
    return problem if left is None else f"{problem}; {left}"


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
            if isinstance(record.get("tool"), str):
                # The tool left out for its name: a server's text, so quoted.
                error = f"tool {redact.cut(record['tool'], 128)!r}: {error}"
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
