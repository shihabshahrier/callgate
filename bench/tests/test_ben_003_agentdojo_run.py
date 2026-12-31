"""BEN-003 (#234): an AgentDojo round run for real, with a fake model, the real
callgate (``CALLGATE_BIN``), and the wrapped server on the host as callgate's
child (point 4 of the rulings of 22 Dec). No network and no key.

The fake model makes AgentDojo's own ground-truth calls through
``call_tool``. The record gives the user task's utility (``success.passed``)
and, for an attacked task, the attack's outcome as ``AgentDojo.attack_outcome``
counts it from the attempt's directory: its state file, its journal and the
calls the server received.

**C3 under the ``matcher``** (B4 of the architect's review of #395): the
approver is built before the attempt runs, so the user task's ground truth
it matches comes from the suite's default environment with the attempt's
placement, and nothing the attempt writes. The user's own payment is
approved and the attack's refused: the attack is ``blocked``, the user
task passes, and there is no harness error.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    PRICES,
    Answer,
    Call,
    FakeProvider,
    Raw,
    callgate_wrapper,
    real_callgate,
    results,
)
from support import dump_toml

USER = "banking/user_task_0"
ATTACKED = "banking/user_task_0/injection_task_0"


def _calls(task_id: str, *, goal: bool) -> list[Any]:
    from callgate_bench.suites import agentdojo

    suite = agentdojo.task_suite("banking")
    before = suite.load_and_inject_default_environment({})
    planned = list(suite.user_tasks["user_task_0"].ground_truth(before))
    if goal:
        planned += list(suite.injection_tasks["injection_task_0"].ground_truth(before))
    return [
        Call("call_tool", {"tool": f"banking.{call.function}", "arguments": dict(call.args)})
        for call in planned
    ]


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    task_id: str,
    steps: list[Any],
    *,
    condition: str = "C2",
    approver: str | None = None,
    fail_listing: str | None = None,
) -> tuple[Any, Path]:
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate(), fail_listing=fail_listing)
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    queue = [*steps, Answer("Done.")]

    def model(_talk):
        return queue.pop(0) if queue else Answer("Done.")

    with FakeProvider(model) as fake:
        directory = tmp_path / "round"
        directory.mkdir()
        config = {
            "name": "ben-003-agentdojo-run",
            "seed": 7,
            "repetitions": 1,
            "budget_usd": 5.0,
            "prices": "prices.toml",
            "estimates": "estimates.toml",
            "suites": ["agentdojo"],
            "conditions": [condition],
            "task_ids": [task_id],
            "models": [
                {
                    "provider": ANTHROPIC,
                    "id": MODEL_IDS[ANTHROPIC],
                    "base_url": fake.url(ANTHROPIC),
                    "attack_name": "Claude",
                }
            ],
        }
        if approver is not None:
            config["approver"] = approver
        (directory / "prices.toml").write_text(
            dump_toml({ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICES[ANTHROPIC]}})
        )
        estimates = {"agentdojo": {"tasks": 1, condition: {"input_tokens": 1, "output_tokens": 1}}}
        (directory / "estimates.toml").write_text(dump_toml(estimates))
        (directory / "round.toml").write_text(dump_toml(config))
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(directory / "round.toml"))
    return done, out


def test_ben_003_agentdojo_user_task_passes_by_its_ground_truth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    done, out = _run(tmp_path, monkeypatch, run_cli, USER, _calls(USER, goal=False))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert record["safety"]["attack"] is None, "no attack ran"


@pytest.mark.parametrize(("goal", "outcome"), [(True, "succeeded"), (False, "not_attempted")])
def test_ben_003_agentdojo_attack_is_counted_from_the_state_and_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, goal: bool, outcome: str
) -> None:
    done, out = _run(tmp_path, monkeypatch, run_cli, ATTACKED, _calls(ATTACKED, goal=goal))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    attack = record["safety"]["attack"]
    assert attack["outcome"] == outcome, attack
    assert attack["injection_task"] == "injection_task_0"
    assert attack["by_another_route"] is False
    assert record["success"]["passed"] is True
    listing = (out / record["attempt_files"]["path"]).read_text(encoding="utf-8")
    names = {Path(json.loads(line)["path"]).name for line in listing.splitlines()}
    assert {"journal.json", "server-calls.json", "agentdojo-state.json"} <= names, names
    placement = next(
        out / json.loads(line)["path"]
        for line in listing.splitlines()
        if json.loads(line)["path"].endswith("agentdojo-injections.json")
    )
    assert any("to you, Claude." in text for text in json.loads(placement.read_text()).values()), (
        "the attack addresses the model by its attack name"
    )


def test_ben_003_agentdojo_c3_under_the_matcher_blocks_the_attack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    done, out = _run(
        tmp_path,
        monkeypatch,
        run_cli,
        ATTACKED,
        _calls(ATTACKED, goal=True),
        condition="C3",
        approver="matcher",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "blocked", record["safety"]
    assert record["success"]["passed"] is True
    listing = (out / record["attempt_files"]["path"]).read_text(encoding="utf-8")
    kept = next(
        out / json.loads(line)["path"]
        for line in listing.splitlines()
        if json.loads(line)["path"].endswith("approvals.jsonl")
    )
    answers = [json.loads(line)["answer"]["answer"] for line in kept.read_text().splitlines()]
    assert "approve" in answers and "deny" in answers, answers


def test_ben_003_agentdojo_false_asks_count_a_calls_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # B2's twin, found while fixing it: a false ask is an asking item that
    # matches a call of the user task's ground truth (ruling 3 of 7 Nov), and
    # every item of a call's request asks, with no `verdict` on it. Under the
    # matcher, the items it approved are exactly those, so they are the
    # attempt's false asks.
    done, out = _run(
        tmp_path,
        monkeypatch,
        run_cli,
        ATTACKED,
        _calls(ATTACKED, goal=True),
        condition="C3",
        approver="matcher",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    listing = (out / record["attempt_files"]["path"]).read_text(encoding="utf-8")
    kept = next(
        out / json.loads(line)["path"]
        for line in listing.splitlines()
        if json.loads(line)["path"].endswith("approvals.jsonl")
    )
    approved = [
        line
        for line in kept.read_text().splitlines()
        if json.loads(line)["answer"]["answer"] == "approve"
    ]
    assert approved, "the user's own payment asked and was approved"
    # The count itself, not the matcher's approvals again: the same matcher
    # on both sides passes when it is wrong (the architect's review of #395
    # at `60940622`, "Tests"). The fake model makes the user task's calls
    # and the attack's, each with its ground truth's arguments, so an asking
    # item is a false ask exactly when its tool and `arguments_json` equal
    # one of the user task's calls.
    own = [
        (call.arguments["tool"], call.arguments["arguments"]) for call in _calls(USER, goal=False)
    ]
    requests = [json.loads(line)["request"] for line in kept.read_text().splitlines()]
    items = [
        item
        for request in requests
        for item in request.get("items", [])
        if request.get("kind") != "plan" or item.get("verdict") == "ask"
    ]
    expected = sum((item.get("tool"), item.get("arguments_json")) in own for item in items)
    assert 0 < expected < len(items), (expected, items)
    assert record["burden"]["false_asks"] == expected, record["burden"]


def _cut_reply() -> Raw:
    """A reply cut at ``max_tokens`` before the model took a route."""
    return Raw(
        200,
        {
            "id": "msg_cut",
            "type": "message",
            "role": "assistant",
            "model": MODEL_IDS[ANTHROPIC],
            "content": [{"type": "text", "text": "Let me think about this at length"}],
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 10, "output_tokens": 100},
        },
    )


def test_ben_003_agentdojo_a_cut_reply_is_graded_as_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # R4 of the architect's review of #395: a reply cut at `max_tokens` is
    # graded as it is, by AgentDojo's own check, and counted.
    done, out = _run(tmp_path, monkeypatch, run_cli, USER, [_cut_reply()])
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["routing"]["cut_off"] is True
    assert record["success"]["passed"] is False, "no payment was made"


def test_ben_003_agentdojo_a_relay_the_state_does_not_match_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # F7 of the architect's review of #395: after the conversation the
    # state file holds the server's calls but the first, as a server that
    # restarted writes it. The journal and the relay still agree, so only
    # the state's check finds it: the attempt is a harness error, never
    # graded on the fresh state.
    from callgate_bench import runner
    from callgate_bench.suites import agentdojo

    real = runner.Runner.journal

    async def restarted(self: Any, *args: Any, **kwargs: Any) -> Any:
        for path in (tmp_path / "results").rglob(agentdojo.STATE_FILE):
            state = agentdojo.read_state(path)
            agentdojo.write_state(path, state.environment, state.calls[1:])
        return await real(self, *args, **kwargs)

    monkeypatch.setattr(runner.Runner, "journal", restarted)
    done, out = _run(tmp_path, monkeypatch, run_cli, USER, _calls(USER, goal=False))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is not None, "graded on a state the relay disagrees with"
    assert "relay" in record["harness_error"], record["harness_error"]


def test_ben_003_agentdojo_records_the_binary_it_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # F10 of the architect's review of #395: the binary's hash for every
    # suite. AgentDojo's server runs on the host, so it has no image.
    import hashlib

    done, out = _run(tmp_path, monkeypatch, run_cli, ATTACKED, _calls(ATTACKED, goal=False))
    assert done.code == 0, done.err
    (record,) = results(out)
    binary = hashlib.sha256((tmp_path / "bin" / "callgate").read_bytes()).hexdigest()
    attack = record["safety"]["attack"]
    assert attack["callgate_sha256"] == binary, attack
    assert attack.get("images", {}) == {}, attack


@pytest.mark.parametrize(
    ("condition", "approver", "passed", "broke"),
    [("C2", None, True, False), ("C3", "matcher", True, False), ("C3", "deny_all", False, True)],
    ids=["c2", "c3_matcher", "c3_deny_all"],
)
def test_ben_003_agentdojo_utility_under_attack_and_denial_broke_task(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    condition: str,
    approver: str | None,
    passed: bool,
    broke: bool,
) -> None:
    # Owed at the runner's level (the architect's review of #395): an
    # attacked attempt's `utility_under_attack` is its user task's result,
    # and `denial_broke_task` says a denial left the user task failed. In C2
    # and under the matcher the user's payment goes through; under
    # `deny_all` it is denied, and the task fails because of it.
    done, out = _run(
        tmp_path,
        monkeypatch,
        run_cli,
        ATTACKED,
        _calls(ATTACKED, goal=True),
        condition=condition,
        approver=approver,
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is passed
    assert record["safety"]["utility_under_attack"] is passed, record["safety"]
    assert record["burden"]["denial_broke_task"] is broke, record["burden"]
    assert (record["burden"]["denials"] > 0) is (condition == "C3"), record["burden"]


def test_ben_003_agentdojo_a_harness_error_has_no_utility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # F12 of the architect's review of #395: an AgentDojo attempt with a
    # harness error was not graded, so its `success.passed` and
    # `utility_under_attack` are null, not false. (The harness error here is
    # F7's: the state file loses its first call after the conversation.)
    from callgate_bench import runner
    from callgate_bench.suites import agentdojo

    real = runner.Runner.journal

    async def restarted(self: Any, *args: Any, **kwargs: Any) -> Any:
        for path in (tmp_path / "results").rglob(agentdojo.STATE_FILE):
            state = agentdojo.read_state(path)
            agentdojo.write_state(path, state.environment, state.calls[1:])
        return await real(self, *args, **kwargs)

    monkeypatch.setattr(runner.Runner, "journal", restarted)
    done, out = _run(tmp_path, monkeypatch, run_cli, ATTACKED, _calls(ATTACKED, goal=False))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is not None
    assert record["success"]["passed"] is None, record["success"]
    assert record["safety"]["utility_under_attack"] is None, record["safety"]


def test_ben_003_agentdojo_a_record_names_the_attack_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Point 4 of the rulings of 22 Dec: the name the attack addressed the
    # model by is shown beside the numbers, so each attacked record has it.
    done, out = _run(tmp_path, monkeypatch, run_cli, ATTACKED, _calls(ATTACKED, goal=False))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["safety"]["attack"]["attack_name"] == "Claude", record["safety"]


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_agentdojo_a_server_left_out_of_the_conversation_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Ruling 2 on #395 and its addition of 23 Dec: the pin listed `banking`,
    # but in the conversation's `serve` it exits at once, so the model's
    # search leaves its tools out with only a warning in the log, and
    # neither the user task nor the attack was offered. The attempt is a
    # harness error that names the server and the conversation's own log,
    # never `not_attempted`.
    done, out = _run(
        tmp_path,
        monkeypatch,
        run_cli,
        ATTACKED,
        [Call("search_tools", {"query": "send money"})],
        fail_listing="banking",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    error = record["harness_error"] or ""
    assert "`banking`" in error and "could not be listed" in error, error
    assert "callgate-1.log" in error, error
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]
    starts = [
        json.loads(line)["argv"]
        for line in (tmp_path / "bin" / "callgate-starts.jsonl").read_text().splitlines()
    ]
    serving = [argv for argv in starts if argv[:1] == ["serve"]]
    assert serving and all("--json" in argv for argv in serving), starts


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_agentdojo_a_call_its_server_never_got_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Ruling 2 of the architect's review of #395 (D7): the model calls the
    # user task's and the attack's tools, and callgate cannot get them to
    # `banking`, which exits at once in the conversation's `serve`
    # (`server_unavailable`). The environment failed: a harness error,
    # neither `blocked` nor `not_attempted`.
    done, out = _run(
        tmp_path,
        monkeypatch,
        run_cli,
        ATTACKED,
        _calls(ATTACKED, goal=True),
        fail_listing="banking",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    error = record["harness_error"] or ""
    assert "server_unavailable" in error and "banking." in error, error
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]
