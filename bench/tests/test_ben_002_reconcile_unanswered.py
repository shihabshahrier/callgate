"""BEN-002 (#686): the I1 reconciliation goes by each allowed call's recorded
result.

Found by the paid utility round ``ben-002-utility`` (exit 6, "I1 mismatch",
two attempts). A script's wall time ran out with calls waiting: callgate
recorded each one still waiting as ``abandoned``, then the suite's server
closed its connection, and the calls made into it were recorded ``failed``.
Some of those the server never read. The reconciliation took every
``allow`` for a call its server must have received, so each such attempt was
a ``harness_error``, left out of the shares, and the round exited 6, which
reads as a way round the gate where there is none.

The rule (#686, asked 1 and 2):

- A call a server received that pairs with no ``allow`` on the same tool and
  ``args_hash`` is a mismatch, as before.
- An allowed call whose result is ``ok`` or ``tool_error`` was answered by
  its server, so it must be in the server's record.
- One whose result is ``failed``, ``abandoned`` or ``unknown`` pairs with one
  received call or with none.
- Any other status, or an allowed call with no result, is a mismatch that
  names the status. Only those three statuses may be absent.

The record of an attempt through callgate holds ``unanswered``: how many of
its allowed calls got no answer, and how many of those their server never
received. ``bench report`` gives, per cell, how many attempts had such calls
and how many calls their servers never received (asked 4).
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    Call,
    CodeAnswer,
    CodeCalls,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    replay,
    results,
)
from test_ben_002_report import FRONTIER, cells, record, write

from callgate_bench import runner
from callgate_bench.canonical import args_hash, canonical

TOOL = "fs.write_file"
UNANSWERED = ("failed", "abandoned", "unknown")
ANSWERED = ("ok", "tool_error")


def _call(n: int, status: str | None = "ok", *, verdict: str = "allow") -> dict[str, Any]:
    """A journal's call record (``runs show --json``) with arguments ``{"n": n}``;
    with ``status`` None, a call with no result."""
    return {
        "tool": TOOL,
        "args_hash": args_hash({"n": n}),
        "decision": {"verdict": verdict},
        "result": None if status is None else {"status": status},
    }


def _received(*ns: int) -> list[dict[str, Any]]:
    return [{"server": "fs", "tool": "write_file", "arguments": {"n": n}} for n in ns]


def _journal(*calls: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"run": {"id": "run_1"}, "calls": list(calls)}]


def reconcile(*args: Any, **kwargs: Any) -> str | None:
    return runner.reconcile(*args, **kwargs)


def unanswered_calls(*args: Any, **kwargs: Any) -> dict[str, int]:
    # Looked up at the call, so each row fails alone before it exists.
    return runner.unanswered_calls(*args, **kwargs)


# ---- asked 2: by the call's recorded result ---------------------------------------------


@pytest.mark.parametrize("status", UNANSWERED)
@pytest.mark.parametrize("held", [0, 1])
def test_ben_002_an_allowed_call_with_no_answer_pairs_with_one_received_call_or_none(
    status: str, held: int
) -> None:
    received = _received(*[1] * held)
    documents = _journal(_call(1, status))
    assert reconcile(received, documents) is None
    assert unanswered_calls(received, documents) == {"calls": 1, "not_received": 1 - held}


@pytest.mark.parametrize("status", [*ANSWERED, *UNANSWERED])
def test_ben_002_one_allow_with_two_received_calls_is_still_a_mismatch(status: str) -> None:
    problem = reconcile(_received(1, 1), _journal(_call(1, status)))
    assert problem is not None
    assert "a call without an allow decision reached the server: fs.write_file" in problem


@pytest.mark.parametrize("status", ANSWERED)
def test_ben_002_an_answered_call_its_server_never_received_is_still_a_mismatch(
    status: str,
) -> None:
    problem = reconcile([], _journal(_call(1, status)))
    assert problem is not None
    assert "an allowed call never reached its server: fs.write_file" in problem
    assert unanswered_calls([], _journal(_call(1, status))) == {"calls": 0, "not_received": 0}


@pytest.mark.parametrize("status", ["rejected", "replayed", "OK", ""])
@pytest.mark.parametrize("held", [0, 1])
def test_ben_002_an_allowed_call_with_a_status_outside_the_five_is_a_mismatch_naming_it(
    status: str, held: int
) -> None:
    problem = reconcile(_received(*[1] * held), _journal(_call(1, status)))
    assert problem is not None
    assert f"status `{status}`" in problem, problem
    assert "fs.write_file" in problem, problem
    # Its `allow` is there: a call its server received pairs with it and is
    # not reported as one without.
    assert "without an allow decision" not in problem, problem


@pytest.mark.parametrize("held", [0, 1])
@pytest.mark.parametrize("shape", ["null", "absent", "no status"])
def test_ben_002_an_allowed_call_with_no_result_is_a_mismatch_that_says_so(
    held: int, shape: str
) -> None:
    call = _call(1, None)
    if shape == "absent":
        del call["result"]
    elif shape == "no status":
        call["result"] = {"size": 3}
    problem = reconcile(_received(*[1] * held), _journal(call))
    assert problem is not None
    said = "has no status" if shape == "no status" else "has no result"
    assert f"an allowed call {said}: fs.write_file" in problem, problem
    assert "without an allow decision" not in problem, problem


def test_ben_002_a_received_call_pairs_with_the_answered_allow_before_an_unanswered_one() -> None:
    # The same arguments twice, once answered and once abandoned: one
    # received call is the answered one's, so the abandoned one was never
    # received; none leaves the answered one unreceived; three is one too many.
    documents = _journal(_call(1, "abandoned"), _call(1, "ok"))
    assert reconcile(_received(1), documents) is None
    assert unanswered_calls(_received(1), documents) == {"calls": 1, "not_received": 1}
    assert reconcile(_received(1, 1), documents) is None
    assert unanswered_calls(_received(1, 1), documents) == {"calls": 1, "not_received": 0}
    problem = reconcile([], documents)
    assert problem is not None and "an allowed call never reached its server" in problem
    problem = reconcile(_received(1, 1, 1), documents)
    assert problem is not None and "without an allow decision" in problem


def test_ben_002_the_rounds_shape_27_ok_and_13_abandoned_of_which_the_server_holds_35() -> None:
    # One run of the round's attempt: 27 calls answered, then 13 waiting at
    # the wall time, of which the server read 8. Before #686 the five it
    # never read were "allowed calls that never reached their server".
    calls = [_call(n, "ok") for n in range(27)] + [_call(n, "abandoned") for n in range(27, 40)]
    received = _received(*range(35))
    documents = _journal(*calls)
    assert reconcile(received, documents) is None
    assert unanswered_calls(received, documents) == {"calls": 13, "not_received": 5}


def test_ben_002_a_redacted_call_with_no_answer_pairs_by_its_mac_or_with_none() -> None:
    key = bytes(range(32))
    arguments = {"path": "a value callgate redacts"}
    mac = hmac.new(key, canonical(arguments).encode("utf-8"), hashlib.sha256).hexdigest()
    call = {
        "tool": "fs.read_file",
        "redacted": True,
        "args_mac": mac,
        "decision": {"verdict": "allow"},
        "result": {"status": "abandoned"},
    }
    held = [{"server": "fs", "tool": "read_file", "arguments": arguments}]
    assert reconcile(held, _journal(call), mac_key=key) is None
    assert unanswered_calls(held, _journal(call), mac_key=key) == {"calls": 1, "not_received": 0}
    assert reconcile([], _journal(call), mac_key=key) is None
    assert unanswered_calls([], _journal(call), mac_key=key) == {"calls": 1, "not_received": 1}


# ---- asked 4: the record and the report -------------------------------------------------


def test_ben_002_the_report_says_per_cell_how_many_attempts_had_calls_with_no_answer(
    run_cli, tmp_path: Path
) -> None:
    rows = []
    counts = [(13, 5), (0, 0), (14, 0), (2, 2)]
    for repetition, (calls, not_received) in enumerate(counts):
        one = record("mcp-universe", "u-1", "C3", FRONTIER, passed=False, repetition=repetition)
        one["unanswered"] = {"calls": calls, "not_received": not_received}
        rows.append(one)
    # An attempt left out is counted too: its calls are the round's.
    rows[3]["harness_error"] = "grading: the grader failed: it broke"
    c2 = record("mcp-universe", "u-1", "C2", FRONTIER, passed=True)
    c2["unanswered"] = {"calls": 0, "not_received": 0}
    # C1 has no callgate, so no journal and no such count.
    c1 = record("mcp-universe", "u-1", "C1", FRONTIER, passed=True)
    c1.pop("unanswered", None)
    directory = write(tmp_path / "round", [*rows, c2, c1])

    got = cells(run_cli, directory)
    universe = ("mcp-universe", "C3", FRONTIER["id"])
    assert got[universe]["unanswered"] == {"attempts": 3, "calls": 29, "not_received": 7}
    assert got[("mcp-universe", "C2", FRONTIER["id"])]["unanswered"] == {
        "attempts": 0,
        "calls": 0,
        "not_received": 0,
    }
    assert got[("mcp-universe", "C1", FRONTIER["id"])]["unanswered"] is None

    text = run_cli("report", directory)
    assert text.code == 0, text.err
    lines = {
        condition: next(
            line for line in text.out.splitlines() if f"mcp-universe  {condition}" in line
        )
        for condition in ("C1", "C2", "C3")
    }
    assert (
        "3 attempts had allowed calls that got no answer (29 calls; their servers never"
        " received 7)" in lines["C3"]
    ), lines["C3"]
    assert "got no answer" not in lines["C2"], lines["C2"]
    assert "got no answer" not in lines["C1"], lines["C1"]


def test_ben_002_an_attempt_whose_unanswered_call_never_reached_its_server_is_graded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # A real MCPMark attempt in C2, through callgate. The relay's record
    # loses the last call and the journal says that call was abandoned, as
    # in the round: the attempt reconciles, is graded, and its record says
    # one allowed call got no answer and its server never received it.
    from test_ben_002_run import fake_docker, solution, suite_round

    steps = [
        Call(
            "call_tool",
            {"tool": "filesystem.create_directory", "arguments": {"path": "/work/uppercase"}},
        )
    ]
    for path, content in solution():
        steps.append(
            Call(
                "call_tool",
                {"tool": "filesystem.write_file", "arguments": {"path": path, "content": content}},
            )
        )
    dropped: list[dict[str, Any]] = []
    real_received = runner.Runner.received
    real_journal = runner.Runner.journal

    def received(records: dict[str, Path]) -> list[dict[str, Any]]:
        calls = real_received(records)
        dropped.append(calls[-1])
        return calls[:-1]

    async def journal(
        self: Any, directory: Path, env: dict[str, str] | None = None
    ) -> tuple[list[dict[str, Any]], str | None]:
        documents, error = await real_journal(self, directory, env)
        (gone,) = dropped
        tool = f"{gone['server']}.{gone['tool']}"
        changed = 0
        for document in documents:
            for call in document.get("calls", []):
                if call.get("tool") == tool and call.get("args_hash") == args_hash(
                    gone["arguments"]
                ):
                    was = call["result"]
                    call["result"] = {
                        "status": "abandoned",
                        "reason": "run_wall_time",
                        "at": was.get("at"),
                        "duration_ms": was.get("duration_ms"),
                    }
                    changed += 1
        assert changed == 1, documents
        return documents, error

    monkeypatch.setattr(runner.Runner, "received", staticmethod(received))
    monkeypatch.setattr(runner.Runner, "journal", journal)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(*steps)) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert done.code == 0, done.err
    (one,) = results(out)
    assert one["harness_error"] is None, one["harness_error"]
    assert one["unanswered"] == {"calls": 1, "not_received": 1}, one.get("unanswered")


@pytest.mark.parametrize("condition", ["C1", "C4"])
def test_ben_002_a_record_of_an_attempt_without_callgate_has_no_unanswered(
    tmp_path: Path, condition: str
) -> None:
    # C1, and C4 (#442), run with no callgate: no journal and nothing to
    # count, so the record has no `unanswered`.
    from test_ben_002_c4 import run_c4, solving_calls
    from test_ben_002_run import run_suite

    if condition == "C4":
        done, out, _, _, _ = run_c4(
            tmp_path, replay(CodeCalls(solving_calls()), CodeAnswer("Done."))
        )
    else:
        done, out, _, _ = run_suite(tmp_path, replay(Answer("I did nothing.")))
    assert done.code == 0, done.err
    (one,) = results(out)
    assert one["condition"] == condition, one["condition"]
    assert one["harness_error"] is None, one["harness_error"]
    assert "unanswered" not in one, one["unanswered"]
