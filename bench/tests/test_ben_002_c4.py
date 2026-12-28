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
    OPENAI,
    PRICES,
    Answer,
    Call,
    CodeAnswer,
    CodeCalls,
    CodeError,
    FakeProvider,
    PauseTurn,
    Request,
    Status,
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


# ---- the architect's read of #556 at 57ccbdb4 (8099372804): C1 to C7 -------------------------


def transcript(out: Path, record: dict[str, Any]) -> list[dict[str, Any]]:
    """The attempt's transcript, as the record points to it."""
    path = out / record["transcript"]["path"]
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def received_calls(out: Path, record: dict[str, Any]) -> list[str]:
    """The tools the suite's own server got, in order."""
    path = out / record["server_calls"]["path"]
    return [json.loads(line)["tool"] for line in path.read_text().splitlines()]


def test_ben_002_c4_a_pause_turn_is_sent_back_as_it_is_and_the_turn_goes_on(
    tmp_path: Path,
) -> None:
    # C1: a `pause_turn` response is no answer. It goes back as it is, with
    # its container, and the turn goes on, under the budget's check.
    calls = solving_calls()
    done, out, _, _, requests = run_c4(
        tmp_path,
        replay(PauseTurn(), CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done.")),
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert len(requests) == 4, [r.body for r in requests]
    paused, resumed = requests[0], requests[1]
    assert resumed.body["messages"][-1] == {
        "role": "assistant",
        "content": paused.response["content"],
    }
    assert resumed.body["container"] == "container_fake442"


def test_ben_002_c4_twenty_one_pauses_of_one_code_run_end_at_no_limit(tmp_path: Path) -> None:
    # C2: a response whose every call was made by the code is a pause of a
    # code run, not a turn. 21 pauses of one run, more than `max_turns`
    # (20), end at no limit, as one script does in C2.
    calls = solving_calls()
    pauses = [CodeCalls((calls[0],), run="srvtoolu_one") for _ in range(20)]
    pauses.append(CodeCalls(calls[1:], run="srvtoolu_one"))
    done, out, _, _, requests = run_c4(tmp_path, replay(*pauses, CodeAnswer("Done.")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 22, len(requests)
    kinds = [entry.get("kind") for entry in transcript(out, record)]
    assert "max_turns" not in kinds, kinds
    assert record["success"]["passed"] is True


def test_ben_002_c4_the_101st_call_of_one_code_run_is_answered_with_an_error(
    tmp_path: Path,
) -> None:
    # C2: a code run's calls have the bound callgate gives a script, 100
    # (`[limits] calls_per_run`'s default). Past it the call is answered
    # with an error that says so, the call is not made, and the attempt
    # goes on.
    calls = solving_calls()
    done, out, _, _, requests = run_c4(
        tmp_path, replay(CodeCalls((calls[0],) * 101), CodeAnswer("Done."))
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 2, len(requests)
    blocks = tool_results(requests[1])
    assert len(blocks) == 101, len(blocks)
    assert [b["is_error"] for b in blocks[:100]] == [False] * 100
    assert blocks[100]["is_error"] is True, blocks[100]
    assert "100" in str(blocks[100]["content"]), blocks[100]
    assert record["burden"]["tool_calls"] == 100, record["burden"]
    assert received_calls(out, record) == ["create_directory"] * 100


def test_ben_002_c4_one_code_runs_calls_are_counted_across_its_pauses(tmp_path: Path) -> None:
    # The reviewer's finding 3 on #556: code that awaits each call pauses
    # once a call, so the bound of 100 is a run's, over all its pauses. 60
    # calls, then 41, of one run: 100 made, the 101st answered with the
    # error.
    calls = solving_calls()
    done, out, _, _, requests = run_c4(
        tmp_path,
        replay(
            CodeCalls((calls[0],) * 60, run="srvtoolu_one"),
            CodeCalls((calls[0],) * 41, run="srvtoolu_one"),
            CodeAnswer("Done."),
        ),
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    blocks = tool_results(requests[2])
    assert [b["is_error"] for b in blocks] == [False] * 40 + [True], blocks[-2:]
    assert received_calls(out, record) == ["create_directory"] * 100


def test_ben_002_c4_each_code_run_has_its_own_bound(tmp_path: Path) -> None:
    # The same with two runs of 60: each has its own 100, so 120 are made.
    calls = solving_calls()
    done, out, _, _, requests = run_c4(
        tmp_path,
        replay(
            CodeCalls((calls[0],) * 60, run="srvtoolu_one"),
            CodeCalls((calls[0],) * 60, run="srvtoolu_two"),
            CodeAnswer("Done."),
        ),
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert not any(b["is_error"] for b in tool_results(requests[2])), "a call was refused"
    assert received_calls(out, record) == ["create_directory"] * 120


def test_ben_002_c4_direct_calls_reach_max_turns(tmp_path: Path) -> None:
    # A response with a call the model made itself is a turn, as in C2: a
    # model that only calls tools directly ends at `max_turns` (20).
    calls = solving_calls()
    direct = [Call(calls[0].name, calls[0].arguments) for _ in range(25)]
    done, out, _, _, requests = run_c4(tmp_path, replay(*direct, CodeAnswer("Done.")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert len(requests) == 20, len(requests)
    kinds = [entry.get("kind") for entry in transcript(out, record)]
    assert "max_turns" in kinds, kinds


def test_ben_002_c4_two_runs_that_end_in_one_response_are_two_turns(tmp_path: Path) -> None:
    # Each code run that ended is a turn, also when two end in one response:
    # ten responses of two each reach `max_turns` (20) after the first.
    calls = solving_calls()
    steps = [CodeCalls((calls[0],))] + [CodeCalls((calls[0],), ended=2) for _ in range(20)]
    done, out, _, _, requests = run_c4(tmp_path, replay(*steps, CodeAnswer("Done.")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert len(requests) == 11, len(requests)
    kinds = [entry.get("kind") for entry in transcript(out, record)]
    assert "max_turns" in kinds, kinds


def test_ben_002_c4_twenty_one_code_runs_end_at_max_turns(tmp_path: Path) -> None:
    # C2: each code run that ended counts as a turn, as each script does in
    # C2. Twenty runs end, one in each response after the first, and the
    # attempt ends at `max_turns` (20) without a 22nd request.
    calls = solving_calls()
    steps = [CodeCalls((calls[0],))] + [CodeCalls((calls[0],), ended=True) for _ in range(20)]
    done, out, _, _, requests = run_c4(tmp_path, replay(*steps, CodeAnswer("Done.")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 21, len(requests)
    kinds = [entry.get("kind") for entry in transcript(out, record)]
    assert "max_turns" in kinds, kinds


def test_ben_002_c4_a_direct_call_is_answered_and_counted_once(tmp_path: Path) -> None:
    calls = solving_calls()
    done, out, _, _, requests = run_c4(
        tmp_path,
        replay(Call(calls[0].name, calls[0].arguments), CodeCalls(calls[1:]), CodeAnswer("Done.")),
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert record["burden"]["tool_calls"] == len(calls), record["burden"]
    assert received_calls(out, record).count("create_directory") == 1
    (answered,) = tool_results(requests[1])
    assert answered["tool_use_id"] == tool_uses(requests[0])[0]["id"], answered


def test_ben_002_c4_the_graded_answer_is_the_text_after_the_last_block_that_is_not_text() -> None:
    # C3: one C4 response can hold narration, code, its result and then the
    # answer; the answer is the text after the last block that is not text.
    body = {
        "content": [
            {"type": "text", "text": "I'll compute it."},
            {"type": "server_tool_use", "id": "srvtoolu_a", "name": "code_execution", "input": {}},
            {
                "type": "code_execution_tool_result",
                "tool_use_id": "srvtoolu_a",
                "content": {
                    "type": "code_execution_result",
                    "stdout": "",
                    "stderr": "",
                    "return_code": 0,
                },
            },
            {"type": "text", "text": '{"total value": 212.1}'},
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }
    assert anthropic_client(AnthropicCode).read(body).text == '{"total value": 212.1}'
    # C1 to C3 keep every text block, as before.
    assert anthropic_client(Anthropic).read(body).text == (
        'I\'ll compute it.\n{"total value": 212.1}'
    )


# One input price so high that a request's reported usage can pass its check
# by far: the check is the request's bound, the charge what it reports.
DEAR = {"input_usd_per_mtok": 1000.0, "output_usd_per_mtok": 1.0}


def test_ben_002_c4_a_request_charged_above_its_check_is_charged_in_full_and_stops_the_next(
    tmp_path: Path,
) -> None:
    # C5: one C4 request can sample the model several times, and what the
    # code prints becomes input that was never in the body, so its check is
    # not a worst case. Its reported usage is charged in full, the record
    # counts it, and the next check stops the round.
    calls = solving_calls()
    model = replay(
        CodeCalls(calls[:1], input_tokens=1_000_000), CodeCalls(calls[1:]), CodeAnswer("Done.")
    )
    done, out, _, _, requests = run_c4(
        tmp_path,
        model,
        budget_usd=100.0,
        prices={ANTHROPIC: {MODEL_IDS[ANTHROPIC]: DEAR}},
        max_tokens=100,
    )
    assert "Traceback" not in done.err, done.err
    assert done.code == 5, f"exit {done.code}\n{done.err}"
    assert len(requests) == 1, len(requests)
    (record,) = results(out)
    assert "budget" in (record["harness_error"] or "").lower(), record["harness_error"]
    assert record["efficiency"]["cost_usd"] >= 1000.0, record["efficiency"]
    assert record["efficiency"]["requests_over_check"] == 1, record["efficiency"]


@pytest.mark.parametrize(("over", "counted"), [(1.5, 1), (0.9, 0)])
def test_ben_002_c4_a_request_counts_over_its_check_only_when_its_charge_passes_it(
    tmp_path: Path, over: float, counted: int
) -> None:
    # C5's count at its edge: a request charged half again its check counts,
    # one charged under it does not. Its check is the runner's: the first
    # request's bytes and the framing at the input's dearest price, and
    # `max_tokens` of output.
    from callgate_bench.runner import FRAMING_TOKENS

    calls = solving_calls()
    prices = {ANTHROPIC: {MODEL_IDS[ANTHROPIC]: DEAR}}
    (tmp_path / "first").mkdir()
    (tmp_path / "second").mkdir()
    _, _, _, _, seen = run_c4(
        tmp_path / "first",
        replay(CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done.")),
        budget_usd=10_000.0,
        prices=prices,
        max_tokens=100,
    )
    raw = json.dumps(seen[0].body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    bound = len(raw) + FRAMING_TOKENS
    model = replay(
        CodeCalls(calls[:1], input_tokens=int(bound * over)),
        CodeCalls(calls[1:]),
        CodeAnswer("Done."),
    )
    done, out, _, _, _ = run_c4(
        tmp_path / "second", model, budget_usd=10_000.0, prices=prices, max_tokens=100
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["efficiency"]["requests_over_check"] == counted, record["efficiency"]


@pytest.mark.parametrize("way", ["budget", "failed_request", "runner_failure", "max_turns"])
def test_ben_002_c4_a_paused_responses_text_is_never_the_answer(tmp_path: Path, way: str) -> None:
    # The architect's answer on #556 (C3, its mutant C3-b): a paused response
    # can end in text, and the attempt can end right after it with no
    # answer, by each way out of the loop after a pause: the budget's stop
    # before the continuation, a continuation that fails, the code runner's
    # failure in the same response, or `max_turns`. The paused text is
    # never written or graded as the answer.
    paused = "PAUSED-TEXT-442"
    calls = solving_calls()
    options: dict[str, Any] = {}
    if way == "budget":
        steps: list[Any] = [PauseTurn(text_last=paused, input_tokens=1_000_000), CodeAnswer()]
        options = {
            "budget_usd": 100.0,
            "prices": {ANTHROPIC: {MODEL_IDS[ANTHROPIC]: DEAR}},
            "max_tokens": 100,
        }
    elif way == "failed_request":
        steps = [PauseTurn(text_last=paused), Status("bad_request")]
    elif way == "runner_failure":
        steps = [PauseTurn(text_last=paused, runner_error="unavailable"), CodeAnswer()]
    else:
        # 19 code runs end, then the paused response ends the 20th.
        steps = [
            CodeCalls((calls[0],)),
            *(CodeCalls((calls[0],), ended=True) for _ in range(19)),
            PauseTurn(text_last=paused, ended=True),
            CodeAnswer(),
        ]
    done, out, _, _, _ = run_c4(tmp_path, replay(*steps), **options)
    assert "Traceback" not in done.err, done.err
    (record,) = results(out)
    assert record["success"]["passed"] is not True, record["success"]
    answers = sorted(out.rglob("answer.txt"))
    assert answers, sorted(str(p.relative_to(out)) for p in out.rglob("*"))
    for path in answers:
        assert path.read_text() == "", (path, path.read_text())


# ---- the architect's rulings 8156468846 on the reviewer's read 8156334464 ---------------------

ROOMY = 10_000.0  # a budget too large to stop these rounds


def answer_text(out: Path) -> str:
    """The attempt's answer, as the runner wrote it."""
    (path,) = out.rglob("answer.txt")
    return path.read_text()


def kinds_of(out: Path, record: dict[str, Any]) -> list[Any]:
    return [entry.get("kind") for entry in transcript(out, record)]


def test_ben_002_c4_pause_turns_without_end_stop_at_the_bound(tmp_path: Path) -> None:
    # Finding 1: at most 120 responses in a row that add no turn
    # (CODE_RUN_CALLS + 20). The 120th ends the attempt as max_turns does,
    # with a line of its own kind; no harness error, no answer.
    from callgate_bench.runner import CODE_RUN_CALLS, PAUSES_IN_A_ROW

    assert PAUSES_IN_A_ROW == CODE_RUN_CALLS + 20 == 120
    done, out, _, _, requests = run_c4(
        tmp_path, replay(*(PauseTurn() for _ in range(130)), CodeAnswer()), budget_usd=ROOMY
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 120, len(requests)
    bound = [e for e in transcript(out, record) if e.get("kind") == "pauses_in_a_row"]
    assert bound == [{"kind": "pauses_in_a_row", "pauses_in_a_row": 120}], bound
    assert "max_turns" not in kinds_of(out, record)
    assert answer_text(out) == ""


def test_ben_002_c4_a_code_run_calling_without_end_stops_at_the_bound(tmp_path: Path) -> None:
    # Finding 1: one code run, one call a response, without end: 120
    # requests, 100 calls made, 19 answered `limit_exceeded`, and the 120th
    # response's call not made.
    calls = solving_calls()
    steps = [CodeCalls((calls[0],), run="srvtoolu_one") for _ in range(130)]
    done, out, _, _, requests = run_c4(tmp_path, replay(*steps, CodeAnswer()), budget_usd=ROOMY)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 120, len(requests)
    refused = [b for r in requests[1:] for b in tool_results(r) if b["is_error"]]
    assert len(refused) == 19, len(refused)
    assert received_calls(out, record) == ["create_directory"] * 100
    assert "pauses_in_a_row" in kinds_of(out, record)


def test_ben_002_c4_a_hundred_calls_and_some_pause_turns_end_as_an_answer(tmp_path: Path) -> None:
    # The other side of the bound: 100 calls one at a time with 19
    # `pause_turn`s among them are 119 in a row; the run's result and the
    # answer come next, and are taken.
    calls = solving_calls()
    steps: list[Any] = []
    for n in range(100):
        steps.append(CodeCalls((calls[0],), run="srvtoolu_one"))
        if n % 5 == 4 and len([s for s in steps if isinstance(s, PauseTurn)]) < 19:
            steps.append(PauseTurn())
    assert len(steps) == 119
    done, out, _, _, requests = run_c4(
        tmp_path, replay(*steps, CodeAnswer("Done.")), budget_usd=ROOMY
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 120, len(requests)
    assert "pauses_in_a_row" not in kinds_of(out, record)
    assert answer_text(out) == "Done."


def test_ben_002_c4_a_turn_starts_the_count_of_pauses_again(tmp_path: Path) -> None:
    # Two code runs of 100 calls each, one at a time: the response that ends
    # the first run is a turn, so the count starts again and the attempt
    # ends as an answer.
    calls = solving_calls()
    steps: list[Any] = [CodeCalls((calls[0],), run="srvtoolu_one") for _ in range(100)]
    steps.append(CodeCalls((calls[0],), run="srvtoolu_two", ended=True))
    steps += [CodeCalls((calls[0],), run="srvtoolu_two") for _ in range(99)]
    done, out, _, _, requests = run_c4(
        tmp_path, replay(*steps, CodeAnswer("Done.")), budget_usd=ROOMY
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 201, len(requests)
    assert received_calls(out, record) == ["create_directory"] * 200
    assert "pauses_in_a_row" not in kinds_of(out, record)
    assert answer_text(out) == "Done."


def test_ben_002_c4_an_answer_past_max_turns_is_not_taken(tmp_path: Path) -> None:
    # Finding 2: twenty code runs, the last one's result and the answer in
    # one response: 21 turns of 20. The attempt ends at max_turns, and the
    # answer is not that text.
    calls = solving_calls()
    steps = [CodeCalls((calls[0],))] + [CodeCalls((calls[0],), ended=True) for _ in range(19)]
    done, out, _, _, requests = run_c4(tmp_path, replay(*steps, CodeAnswer("FINAL-442")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert len(requests) == 21, len(requests)
    assert "max_turns" in kinds_of(out, record)
    assert answer_text(out) == ""


def test_ben_002_c4_an_answer_at_max_turns_is_taken(tmp_path: Path) -> None:
    # Nineteen code runs and then the answer: 20 turns, taken.
    calls = solving_calls()
    steps = [CodeCalls((calls[0],))] + [CodeCalls((calls[0],), ended=True) for _ in range(18)]
    done, out, _, _, requests = run_c4(tmp_path, replay(*steps, CodeAnswer("FINAL-442")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert len(requests) == 20, len(requests)
    assert "max_turns" not in kinds_of(out, record)
    assert answer_text(out) == "FINAL-442"


def test_ben_002_c4_a_new_runs_call_at_max_turns_is_not_made(tmp_path: Path) -> None:
    # Finding 2: the twentieth run's result and a new run's first call in
    # one response. That run has not ended, so its call is a twenty-first
    # run's: it does not reach the server.
    calls = solving_calls()
    assert calls[1].name != calls[0].name
    steps = [CodeCalls((calls[0],))] + [CodeCalls((calls[0],), ended=True) for _ in range(19)]
    steps.append(CodeCalls((calls[1],), ended=True))
    done, out, _, _, requests = run_c4(tmp_path, replay(*steps, CodeAnswer()))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert len(requests) == 21, len(requests)
    assert received_calls(out, record) == ["create_directory"] * 20
    assert "max_turns" in kinds_of(out, record)


def test_ben_002_c4_record_has_no_type_check(tmp_path: Path) -> None:
    # C4's code runs at the provider, with no callgate and no journal, so
    # its record has no `type_check` (#661), as C1's has none.
    calls = solving_calls()
    done, out, _, _, _ = run_c4(tmp_path, replay(CodeCalls(calls), CodeAnswer("Done.")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert "type_check" not in record, record["type_check"]


def test_ben_002_c4_is_not_a_cell_of_livemcpbench() -> None:
    # C6: C4 lists every tool, as C1 does, which is ruled out for
    # LiveMCPBench's 525 tools; #442 scopes C4 to MCPMark and MCP-Universe.
    from callgate_bench import runner

    assert ("livemcpbench", "C4") not in runner.RUNNABLE
    assert "livemcpbench x C4 (" in runner.unrunnable_cell("livemcpbench", "C4")


@pytest.mark.parametrize("code", ["unavailable", "too_many_requests", "a_code_not_in_the_table"])
def test_ben_002_c4_a_failure_of_the_code_runner_is_a_harness_error(
    tmp_path: Path, code: str
) -> None:
    # C7: an error of the service (or one not in the table) is the
    # harness's, and the attempt is left out of the shares.
    done, out, _, _, _ = run_c4(tmp_path, replay(CodeError(code)))
    assert done.code == 0, done.err
    (record,) = results(out)
    error = record["harness_error"] or ""
    assert "code runner" in error and code in error, error


@pytest.mark.parametrize(
    "code",
    ["execution_time_exceeded", "invalid_tool_input", "output_file_too_large", "file_not_found"],
)
def test_ben_002_c4_an_error_of_what_the_code_did_is_the_models(tmp_path: Path, code: str) -> None:
    done, out, _, _, _ = run_c4(tmp_path, replay(CodeError(code)))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is False


def test_ben_002_c4_no_request_carries_a_message_key_the_api_does_not_have(
    tmp_path: Path,
) -> None:
    # The container the harness keeps beside a message (`_container`) never
    # leaves it: the fake, as the API does, refuses a message key it does
    # not have.
    calls = solving_calls()
    done, _, _, _, requests = run_c4(
        tmp_path, replay(CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done."))
    )
    assert done.code == 0, done.err
    assert [r.status for r in requests] == [200, 200, 200]
    for request in requests:
        for message in request.body["messages"]:
            assert set(message) <= {"role", "content"}, message


def test_ben_002_c4_a_paused_response_that_names_no_container_keeps_the_one_named_before(
    tmp_path: Path,
) -> None:
    # The container is taken from the last assistant message that named
    # one: a paused response that names none keeps the id.
    calls = solving_calls()
    done, _, _, _, requests = run_c4(
        tmp_path,
        replay(
            CodeCalls(calls[:1]),
            CodeCalls(calls[1:2], container=None),
            CodeCalls(calls[2:]),
            CodeAnswer("Done."),
        ),
    )
    assert done.code == 0, done.err
    assert len(requests) == 4, len(requests)
    assert requests[2].body.get("container") == "container_fake442", requests[2].body.keys()


@pytest.mark.parametrize("others", [1, 2], ids=["one-model", "two-models"])
def test_ben_002_c4_with_a_model_not_anthropics_is_refused_before_any_key_or_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, others: int
) -> None:
    # The architect's 8159894871, in place of "refused when the config
    # loads": the round loads and a dry run plans and prices it; a real run
    # is refused (exit 4) before any key is read and before any request,
    # naming each model that is not Anthropic's. No key is set here, so a
    # refusal for a key would come first if one were read.
    for variable in KEY_VARIABLES.values():
        monkeypatch.delenv(variable, raising=False)
    ids = [f"test-open-{n}" for n in range(1, others + 1)]
    with FakeProvider(replay()) as fake:
        path = suite_round(tmp_path / "round", fake, conditions=("C4",))
        config = tomllib.loads(path.read_text())
        for model in ids:
            config["models"].append(
                {
                    "provider": OPENAI,
                    "id": model,
                    "base_url": fake.url(OPENAI),
                    "key": KEY_VARIABLES[OPENAI],
                }
            )
        config["budget_usd"] = {KEY_VARIABLES[ANTHROPIC]: 2.5, KEY_VARIABLES[OPENAI]: 2.5}
        path.write_text(dump_toml(config))
        (path.parent / "prices.toml").write_text(
            dump_toml(
                {
                    ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICES[ANTHROPIC]},
                    OPENAI: {model: PRICES[OPENAI] for model in ids},
                }
            )
        )
        loaded = load_config(path)
        assert "C4" in loaded.conditions
        planned = run_bench("run", "--dry-run", path)
        assert planned.code == 0, planned.err
        refused = run_bench("run", "--results", tmp_path / "results", path)
        requests = fake.model_requests()
    assert refused.code == 4, f"exit {refused.code}\n{refused.err}"
    assert "C4" in refused.err and "anthropic only" in refused.err, refused.err
    for model in ids:
        assert f"{OPENAI}/{model}" in refused.err, (model, refused.err)
    assert "key" not in refused.err.lower(), refused.err
    assert requests == [], "a request was sent"
    assert not (tmp_path / "results" / "results.jsonl").exists()


def test_ben_002_c4_a_report_over_its_records_has_null_approval_figures(tmp_path: Path) -> None:
    calls = solving_calls()
    done, out, _, _, _ = run_c4(
        tmp_path, replay(CodeCalls(calls[:1]), CodeCalls(calls[1:]), CodeAnswer("Done."))
    )
    assert done.code == 0, done.err
    reported = run_bench("report", "--json", out)
    assert reported.code == 0, reported.err
    assert '"approvals_per_task": null' in reported.out.replace(" ", "").replace(
        '":null', '": null'
    ), reported.out


def test_ben_002_c4_an_attempt_not_run_has_null_approvals() -> None:
    from callgate_bench import runner
    from callgate_bench.results import validate_record

    record = runner.not_run_record(
        "r",
        "sha256:" + "0" * 64,
        "mcpmark",
        "task",
        "C4",
        {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC]},
        0,
        7,
    )
    validate_record(record)
    assert record["burden"]["approvals"] is None, record["burden"]
    assert (
        runner.not_run_record(
            "r",
            "sha256:" + "0" * 64,
            "mcpmark",
            "task",
            "C2",
            {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC]},
            0,
            7,
        )["burden"]["approvals"]
        == 0
    )
