"""BEN-002 (#442): C4, the reference runtime, as Anthropic's programmatic
tool calling, against fakes. The model writes code that calls the task's
tools; the code runs in the provider's container and pauses at each call;
the runner calls the suite's own MCP server, with no callgate in the path,
and resumes the code with the result (docs/benchmark/plan.md, "C4 beside
C2").

- Criterion 1: C4 runs MCPMark and MCP-Universe behind the same runner as
  C1 and C2: the same tasks, seeds, graders and record. Its requests name
  the code execution tool, list each of the task's tools callable from
  code, and resume a paused run with its `container` and only
  `tool_result` blocks.
- Criterion 3: the record says what ran. `burden.tool_calls` counts the
  calls the code made, as C2 counts a script's; `round_trips` and tokens
  are the provider's requests and usage; what C4 cannot report
  (approvals, callgate's journal, callgate's times) is null, never 0. The
  manifest names the reference runtime and its version.
- Criterion 4: `budget_usd` stops C4 before a request that could pass it,
  a resume included, and the dry run prices C4 from its own row, measured
  on recordings: the stand-in copied from C2 goes.

Recordings and stand-ins only: no key and no model call (criterion 5).
"""

from __future__ import annotations

import itertools
import json
import re
import shutil
import tomllib
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    CODE_EXECUTION,
    KEY_VARIABLES,
    MODEL_IDS,
    Answer,
    Call,
    CodeAnswer,
    CodeCalls,
    FakeProvider,
    Request,
    callgate_wrapper,
    every_file_text,
    real_callgate,
    replay,
    results,
    run_bench,
    serves,
)
from support import dump_toml
from test_ben_002_run import docker_starts, fake_docker, solution, suite_round

from callgate_bench.config import Model, RunSettings, load_config
from callgate_bench.keys import Key
from callgate_bench.manifest import manifest
from callgate_bench.providers import ANTHROPIC_VERSION, Anthropic, AnthropicCode

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"

# The C1 names of the fake filesystem server's tools, which C4 offers the
# model's code under the same names.
CREATE = "filesystem__create_directory"
WRITE = "filesystem__write_file"


def solving_calls() -> tuple[Call, ...]:
    """The calls that solve the task, as the model's code makes them."""
    calls = [Call(CREATE, {"path": "/work/uppercase"})]
    calls += [Call(WRITE, {"path": path, "content": content}) for path, content in solution()]
    return tuple(calls)


def run_c4(
    tmp_path: Path,
    model,
    *,
    budget_usd: float | None = None,
    prices: dict[str, Any] | None = None,
    max_tokens: int | None = None,
) -> tuple[Any, Path, Path, Path, list[Request]]:
    """One MCPMark attempt in C4 against the fakes: what `bench run` did, the
    results, callgate's and docker's logs, and the requests the fake
    provider received."""
    wrapper, callgate_log = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, docker_log = fake_docker(tmp_path / "docker")
    with FakeProvider(model) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C4",))
        config = tomllib.loads(round_path.read_text())
        if budget_usd is not None:
            config["budget_usd"] = budget_usd
        if max_tokens is not None:
            config["run"] = {"max_tokens": max_tokens}
        round_path.write_text(dump_toml(config))
        if prices is not None:
            (round_path.parent / "prices.toml").write_text(dump_toml(prices))
        out = tmp_path / "results"
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", out, round_path, env=env)
    return done, out, callgate_log, docker_log, fake.model_requests()


def tool_results(request: Request) -> list[dict[str, Any]]:
    """The blocks of the last message of `request`, which resumes a paused run."""
    last = request.body["messages"][-1]
    assert last["role"] == "user", last
    assert isinstance(last["content"], list), last
    return last["content"]


def tool_uses(request: Request) -> list[dict[str, Any]]:
    """The `tool_use` blocks the fake answered `request` with."""
    return [b for b in request.response["content"] if b.get("type") == "tool_use"]


# ---- criterion 1: the runner -----------------------------------------------------------------


def test_ben_002_c4_mcpmark_runs_the_models_code_against_the_servers_and_is_graded(
    tmp_path: Path,
) -> None:
    calls = solving_calls()
    done, out, callgate_log, docker_log, requests = run_c4(
        tmp_path, replay(CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done."))
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["suite"] == "mcpmark" and record["condition"] == "C4"
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert not serves(callgate_log), "C4 never starts callgate"

    assert len(requests) == 3, [r.body for r in requests]
    first = requests[0].body
    # The code execution tool, as the provider's page gives it, and each of
    # the task's tools, callable from code only.
    assert {"type": CODE_EXECUTION, "name": "code_execution"} in first["tools"]
    offered = {t["name"]: t for t in first["tools"] if "input_schema" in t}
    assert {CREATE, WRITE} <= set(offered), sorted(offered)
    for name, tool in offered.items():
        assert tool.get("allowed_callers") == [CODE_EXECUTION], (name, tool)
    assert "container" not in first, "a new attempt starts no container of its own"
    for request in requests:
        assert "anthropic-beta" not in request.headers, request.headers
        assert request.body["tools"] == first["tools"], "a resume changed the tools"

    # Each resume names the paused run's container and carries only one
    # `tool_result` per call the code made, in order.
    for paused, resumed in itertools.pairwise(requests):
        assert resumed.body["container"] == "container_fake442", resumed.body.keys()
        blocks = tool_results(resumed)
        assert [b["type"] for b in blocks] == ["tool_result"] * len(blocks), blocks
        assert [b["tool_use_id"] for b in blocks] == [u["id"] for u in tool_uses(paused)]

    # The suite's own server got the calls, directly, in its locked-down
    # container.
    received = [
        json.loads(line) for line in (out / record["server_calls"]["path"]).read_text().splitlines()
    ]
    assert [c["tool"] for c in received] == ["create_directory"] + ["write_file"] * len(solution())
    (start,) = [a for a in docker_starts(docker_log) if a[:1] == ["run"]]
    assert "none" == start[start.index("--network") + 1]
    assert CANARY_KEYS[ANTHROPIC] not in every_file_text(out)


@pytest.mark.parametrize("suite", ["mcpmark", "mcp-universe"])
def test_ben_002_c4_is_a_runnable_cell_of_both_utility_suites(suite: str) -> None:
    from callgate_bench.runner import RUNNABLE

    assert (suite, "C4") in RUNNABLE


# ---- criterion 3: the record ------------------------------------------------------------------


def test_ben_002_c4_record_counts_the_codes_calls_and_nulls_what_it_cannot_report(
    tmp_path: Path,
) -> None:
    calls = solving_calls()
    done, out, _, _, requests = run_c4(
        tmp_path, replay(CodeCalls(calls[:2]), CodeCalls(calls[2:]), CodeAnswer("Done."))
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    burden, efficiency = record["burden"], record["efficiency"]
    assert burden["tool_calls"] == len(calls), burden
    assert efficiency["round_trips"] == len(requests) == 3, efficiency
    reported = [r.response["usage"] for r in requests]
    assert efficiency["input_tokens"] == sum(u["input_tokens"] for u in reported), efficiency
    assert efficiency["output_tokens"] == sum(u["output_tokens"] for u in reported), efficiency
    # What C4 cannot report is null, never 0 (criterion 3).
    assert burden["approvals"] is None, burden
    assert record["journal"] is None and record["routing"] is None
    for measure in ("callgate_ms", "catalog_ms", "approval_wait_ms"):
        assert efficiency[measure] is None, (measure, efficiency)


def test_ben_002_c4_manifest_names_the_reference_runtime_and_its_version(tmp_path: Path) -> None:
    done, out, _, _, requests = run_c4(tmp_path, replay(Answer("Done.")))
    assert done.code == 0, done.err
    manifest = json.loads((out / "manifest.json").read_text())
    runtime = manifest["reference_runtime"]
    assert runtime["condition"] == "C4", runtime
    assert runtime["name"] == "anthropic programmatic tool calling", runtime
    assert runtime["tool"] == CODE_EXECUTION, runtime
    (request,) = requests
    # The version C4 sent is recorded with every condition's (#442's ruling).
    versions = manifest["api_versions"]
    assert versions["C4"][MODEL_IDS[ANTHROPIC]] == request.headers["anthropic-version"], versions


# ---- criterion 4: the budget and the dry run --------------------------------------------------

# Input dear and output cheap, so that a request's worst case (its
# `max_tokens` of output) is close to what it costs, as in
# test_ben_001_run_budget.
PRICE = {"input_usd_per_mtok": 1000.0, "output_usd_per_mtok": 1.0}


def served(requests: list[Request]) -> float:
    """What the fake provider billed for `requests`, at PRICE."""
    total = 0.0
    for request in requests:
        if request.status != 200:
            continue
        usage = request.response["usage"]
        total += (
            usage["input_tokens"] * PRICE["input_usd_per_mtok"]
            + usage["output_tokens"] * PRICE["output_usd_per_mtok"]
        ) / 1_000_000
    return total


def test_ben_002_c4_budget_stops_it_before_a_request_that_could_pass_it(tmp_path: Path) -> None:
    calls = solving_calls()
    model = replay(CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done."))
    prices = {ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICE}}

    done, out, _, _, requests = run_c4(
        tmp_path / "whole", model, budget_usd=1000.0, prices=prices, max_tokens=100
    )
    assert done.code == 0, done.err
    whole = served(requests)
    assert len(requests) == 3 and whole > 0, [r.status for r in requests]
    # Room for the first two requests and not for the third, a resume of
    # the paused code: the round stops before it.
    budget = round((served(requests[:2]) + whole) / 2, 6)
    assert served(requests[:2]) < budget < whole

    model = replay(CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done."))
    done, out, _, _, requests = run_c4(
        tmp_path / "limited", model, budget_usd=budget, prices=prices, max_tokens=100
    )
    assert "Traceback" not in done.err, done.err
    assert done.code == 5, f"exit {done.code}\n{done.err}"
    assert "budget" in done.err.lower(), done.err
    assert 1 <= len(requests) < 3, [r.status for r in requests]
    assert served(requests) <= budget, f"spent ${served(requests):.6f} of ${budget:.6f}"
    (record,) = results(out)
    assert "budget" in (record["harness_error"] or "").lower(), record["harness_error"]


def test_ben_002_c4_dry_run_prices_it_from_its_own_row_not_c2s(tmp_path: Path) -> None:
    estimates = tomllib.loads((ROUNDS / "estimates.toml").read_text())
    for suite in ("mcpmark", "mcp-universe"):
        assert estimates[suite]["C4"] != estimates[suite]["C2"], (
            f"{suite}: C4's row is still C2's numbers, the stand-in"
        )
    text = (ROUNDS / "estimates.toml").read_text()
    assert "stand-in until the C4 runner" not in text, "the stand-in's note is still there"


# ---- the architect's ruling on #442: one API version, the stand-in's mark, the container ----

C1_TO_C4 = ("C1", "C2", "C3", "C4")


def anthropic_client(kind: type) -> Any:
    """A client of `kind` that is never sent anything."""
    refuse = httpx2.MockTransport(lambda request: httpx2.Response(500))
    http = httpx2.AsyncClient(transport=refuse, trust_env=False)
    model = Model(ANTHROPIC, MODEL_IDS[ANTHROPIC], base_url="http://127.0.0.1:9")
    return kind(model, Key("sk-test-not-a-key"), RunSettings(), http)


def test_ben_002_c4_sends_the_api_version_c1_to_c3_send() -> None:
    # A version that differs between C4 and the others is a difference
    # between conditions that is not the condition.
    direct = anthropic_client(Anthropic).headers()["anthropic-version"]
    code = anthropic_client(AnthropicCode).headers()["anthropic-version"]
    assert code == direct == ANTHROPIC_VERSION, (code, direct)


def test_ben_002_c4_manifest_records_the_api_version_each_condition_sent(tmp_path: Path) -> None:
    with FakeProvider(replay(Answer("Done."))) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=C1_TO_C4)
    recorded = manifest(load_config(round_path))
    assert recorded["api_versions"] == {
        condition: {MODEL_IDS[ANTHROPIC]: ANTHROPIC_VERSION} for condition in C1_TO_C4
    }, recorded.get("api_versions")
    runtime = recorded["reference_runtime"]
    assert runtime["tool"] == CODE_EXECUTION, runtime
    # The provider bills the code execution container's time, which no
    # response reports: the round's record says it is not counted.
    assert runtime["container_time"].startswith("not counted"), runtime


def c4_lines(text: str) -> list[str]:
    """The dry run's table lines of C4 cells."""
    return [line for line in text.splitlines() if re.match(r"\S+\s+C4\s", line)]


def test_ben_002_c4_dry_run_says_stand_in_while_its_row_is_marked(tmp_path: Path) -> None:
    estimates = tomllib.loads((ROUNDS / "estimates.toml").read_text())
    for suite in ("mcpmark", "mcp-universe"):
        c4 = dict(estimates[suite]["C4"])
        source = c4.pop("stand_in", None)
        if c4 == estimates[suite]["C1"]:
            # C1's numbers, not C4's own: the row says so, and where they
            # come from, until #553 measures it.
            assert isinstance(source, str) and "C1" in source, (suite, source)
    phase0 = ROUNDS / "phase0-baseline.toml"
    done = run_bench("run", "--dry-run", phase0)
    assert done.code == 0, done.err
    lines = c4_lines(done.out)
    assert lines, done.out
    for line in lines:
        assert "stand-in" in line, line
    assert re.search(r"^estimated cost: .*stand-in", done.out, re.M), done.out
    assert re.search(r"^C4 container: .*not counted", done.out, re.M), done.out
    done = run_bench("run", "--dry-run", "--json", phase0)
    assert done.code == 0, done.err
    plan = json.loads(done.out)
    cells = [cell for cell in plan["cells"] if cell["condition"] == "C4"]
    assert cells and all(cell["stand_in"] for cell in cells), cells
    assert {(s["suite"], s["condition"]) for s in plan["stand_ins"]} == {
        (cell["suite"], "C4") for cell in cells
    }, plan["stand_ins"]

    # The mark drives it: measured rows, unmarked, are priced as any other.
    measured = tmp_path / "measured"
    shutil.copytree(ROUNDS, measured)
    for suite in ("mcpmark", "mcp-universe"):
        c1 = estimates[suite]["C1"]
        estimates[suite]["C4"] = {
            **c1,
            "input_tokens": c1["input_tokens"] + 1,
            "cache_read_tokens": c1["cache_read_tokens"] + 1,
        }
    (measured / "estimates.toml").write_text(dump_toml(estimates))
    done = run_bench("run", "--dry-run", measured / "phase0-baseline.toml")
    assert done.code == 0, done.err
    assert c4_lines(done.out), done.out
    assert "stand-in" not in done.out, done.out
