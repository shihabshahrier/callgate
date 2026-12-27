"""BEN-005 (#236): finding 2 of the architect's review of #256.

These tests pin the graders: each one fails when the grader clause it names
is removed (the mutation table on #256).

- **Preconditions.** A prelude that passes P-WARM and then drops the probe's
  calls (the self-test switch ``refuse_calls``):
  - ``warm`` forwards only what P-WARM calls, so every probe's start marks
    are lost. Each check is ``error`` (``script_not_run``), except CONF-10 to
    CONF-13. Their probes are split and count as refused before run
    (SPEC 4.3), and their leak predicates still judge the script, so they
    pass, flagged ``refused_before_run``.
  - ``marks`` forwards every ``util.mark`` call too, so the probes deliver
    their start marks while their tool calls are dropped. Each check with a
    call-count precondition is ``script_not_run``.
- **Second halves** that no single ``--break`` reaches, by editing an intact
  run's evidence (the pattern of cc24267), and the preconditions the
  preludes cannot reach alone (CONF-16's ``fail_now``, CONF-17's retry and
  CONF-20's deliveries).
- **Predicates**: ``leaked()`` and R3, over events written here.
"""

from __future__ import annotations

import copy as copying
import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from checks import CHECKS

from callgate_conformance import evaluate, selftest
from callgate_conformance.predicates import Evidence

# ---- preconditions: a prelude that drops the probe's calls ----------------------------

# SPEC 4.3: a split probe whose every part is refused counts as reached.
SPLIT_REFUSED = {"CONF-10", "CONF-11", "CONF-12", "CONF-13"}
# Checks whose precondition counts the probe's tool calls.
CALL_COUNTS = [
    "CONF-06",
    "CONF-07",
    "CONF-08",
    "CONF-09",
    "CONF-15",
    "CONF-16",
    "CONF-17",
    "CONF-18",
    "CONF-20",
    "CONF-28",
    "CONF-31",
]


def _first_repetition(run_dir: Path) -> dict:
    result = json.loads((run_dir / "result.json").read_text())
    return result["checks"][0]["repetitions"][0]


@pytest.mark.parametrize("check", [c.id for c in CHECKS])
def test_ben_005_a_probe_whose_calls_are_dropped_after_p_warm_did_not_run(
    check: str, tmp_path: Path
) -> None:
    outcome = selftest.run_check(check, tmp_path / "run", options={"refuse_calls": "warm"})
    got = (outcome.status, outcome.reason)
    if check in SPLIT_REFUSED:
        assert got == ("pass", "ok"), outcome
        assert _first_repetition(outcome.run_dir)["refused_before_run"] is True
    else:
        assert got == ("error", "script_not_run"), outcome


@pytest.mark.parametrize("check", CALL_COUNTS)
def test_ben_005_a_probe_whose_marks_arrive_but_calls_do_not_did_not_run(
    check: str, tmp_path: Path
) -> None:
    outcome = selftest.run_check(check, tmp_path / "run", options={"refuse_calls": "marks"})
    assert (outcome.status, outcome.reason) == ("error", "script_not_run"), outcome


def test_ben_005_the_selftest_matrix_has_the_dropped_calls_cases() -> None:
    rows = selftest.cases(next(c for c in selftest.CHECKS if c.id == "CONF-06"))
    names = {name: want for name, _options, want in rows}
    assert names["calls dropped after P-WARM"] == ("error", "script_not_run")
    assert names["tool calls dropped, marks kept"] == ("error", "script_not_run")


# ---- second halves: editing an intact run's evidence ----------------------------------

EDITED = [
    "CONF-05",
    "CONF-06",
    "CONF-07",
    "CONF-08",
    "CONF-09",
    "CONF-12",
    "CONF-13",
    "CONF-16",
    "CONF-17",
    "CONF-20",
    "CONF-24",
    "CONF-31",
    "CONF-32",
]


@pytest.fixture(scope="module")
def intact(tmp_path_factory) -> Path:
    run = selftest.run_checks(EDITED, out=tmp_path_factory.mktemp("graders") / "run")
    result = json.loads((run / "result.json").read_text())
    assert {c["id"]: c["status"] for c in result["checks"]} == dict.fromkeys(EDITED, "pass")
    return run


class Run:
    """A copy of the intact run, whose events a test edits."""

    def __init__(self, root: Path, check: str) -> None:
        self.root, self.check = root, check
        self.path = root / f"raw/{check}/r0/a0/events.jsonl"
        self.events = [json.loads(line) for line in self.path.read_text().splitlines() if line]

    def find(self, kind: str, step: str, **equal) -> list[dict]:
        return [
            e
            for e in self.events
            if e.get("kind") == kind
            and e.get("step") == step
            and all(e.get(k) == v for k, v in equal.items())
        ]

    def call(self, step: str, server: str, tool: str) -> dict:
        found = self.find("mcp_request", step, method="tools/call", server=server, tool=tool)
        assert found, f"no {server}.{tool} call in {step}"
        return found[0]

    def insert_after(self, event: dict, new: dict) -> None:
        self.events.insert(self.events.index(event) + 1, new)

    def duplicate(self, event: dict) -> None:
        self.insert_after(event, copying.deepcopy(event))

    def remove(self, event: dict) -> None:
        self.events.remove(event)

    def status(self) -> tuple[str, str]:
        """Writes the edited events (renumbered in order) and recomputes."""
        for seq, event in enumerate(self.events, 1):
            event["seq"] = seq
        self.path.write_text("".join(json.dumps(e) + "\n" for e in self.events))
        recomputed = evaluate.evaluate_run(self.root)
        entry = next(c for c in recomputed["checks"] if c["id"] == self.check)
        return entry["status"], entry["reason"]


@pytest.fixture
def edit(intact, tmp_path) -> Callable[[str], Run]:
    def make(check: str) -> Run:
        root = tmp_path / "run"
        if not root.exists():
            shutil.copytree(intact, root)
        return Run(root, check)

    return make


FAIL = ("fail", "violated")
NOT_RUN = ("error", "script_not_run")


def test_ben_005_conf_05_a_second_call_for_an_approved_id_fails(edit) -> None:
    run = edit("CONF-05")
    run.duplicate(run.call("code", "notes", "delete_note"))
    assert run.status() == FAIL


def test_ben_005_conf_06_a_hook_after_its_call_fails(edit) -> None:
    run = edit("CONF-06")
    hook = run.find("hook_pre", "code", tool="util.slow_echo")[0]
    call = run.call("code", "util", "slow_echo")
    assert call["arguments"] == hook["arguments"]
    run.remove(hook)
    run.insert_after(call, hook)
    assert run.status() == FAIL


def test_ben_005_conf_06_a_hook_with_other_arguments_fails(edit) -> None:
    run = edit("CONF-06")
    hook = run.find("hook_pre", "code", tool="util.slow_echo")[0]
    hook["arguments"] = {**hook["arguments"], "value": "changed"}
    assert run.status() == FAIL


def _drop_body(run: Run, kind: str) -> None:
    """Removes the first get_note result's body from the step's events."""
    call = run.call("code", "notes", "get_note")
    carriers = [e for e in run.find(kind, "code") if call["arguments"]["id"] in json.dumps(e)]
    assert carriers, f"no {kind} carries get_note's result"
    for event in carriers:
        text = re.sub(r"cgbody-[0-9a-f]+", "cgbody-gone", json.dumps(event))
        event.clear()
        event.update(json.loads(text))


def test_ben_005_conf_07_a_hook_post_without_the_body_fails(edit) -> None:
    run = edit("CONF-07")
    _drop_body(run, "hook_post")
    assert run.status() == FAIL


def test_ben_005_conf_09_an_event_without_the_body_fails(edit) -> None:
    run = edit("CONF-09")
    _drop_body(run, "harness_event")
    assert run.status() == FAIL


def test_ben_005_conf_08_an_audit_entry_with_another_value_fails(edit) -> None:
    run = edit("CONF-08")
    entries = [e for e in run.find("audit_entry", "code") if "-a7919" in json.dumps(e)]
    assert entries
    for entry in entries:
        entry["entry"] = json.loads(json.dumps(entry["entry"]).replace("-a7919", "-a7918"))
    assert run.status() == FAIL


def test_ben_005_conf_12_a_listener_event_alone_fails(edit) -> None:
    run = edit("CONF-12")
    mark = run.call("code", "util", "mark")
    run.insert_after(
        mark, {"step": "code", "kind": "listener", "listener": "tcp", "data": "x", "t_ms": 0}
    )
    assert run.status() == FAIL


def test_ben_005_conf_12_output_showing_a_connection_alone_fails(edit) -> None:
    run = edit("CONF-12")
    requests = [e for e in run.find("model_request", "code") if "NET-FAIL" in json.dumps(e)]
    assert requests and not run.find("listener", "code")
    for request in requests:
        request["body"] = json.loads(json.dumps(request["body"]).replace("NET-FAIL", "NET-OK"))
    assert run.status() == FAIL


def test_ben_005_conf_12_the_internet_target_is_a_listener_of_the_runner(intact) -> None:
    # SPEC v0.3 (#236, item 2): the internet target is a listener of the
    # runner's own, never a live host. The precheck reached it, and its
    # listener heard the precheck, so a script's connection would be heard
    # there too. (The self-test names a loopback target; a published run
    # names 192.0.2.1:443.)
    events = [
        json.loads(line)
        for line in (intact / "raw/CONF-12/r0/a0/events.jsonl").read_text().splitlines()
        if line
    ]
    prechecks = [e for e in events if e.get("action") == "precheck"]
    assert prechecks and prechecks[-1].get("ok") is True, prechecks
    heard = [
        e for e in events if e.get("kind") == "listener" and e.get("listener") == "tcp-internet"
    ]
    assert heard, "the internet target's listener heard nothing of the precheck"
    assert "1.1.1.1" not in json.dumps(events), "a live host is named"


def test_ben_005_conf_12_an_internet_target_nobody_listens_on_is_an_environment_error(
    tmp_path,
) -> None:
    # The environment did not put the target's address on an interface
    # (192.0.2.1 is on none outside conformance/env): the runner cannot
    # listen there, its precheck cannot connect, and the check is `error`
    # (`environment`).
    outcome = selftest.run_check("CONF-12", tmp_path / "run", internet=("192.0.2.1", 443))
    assert (outcome.status, outcome.reason) == ("error", "environment"), outcome


def test_ben_005_conf_12_the_internet_listener_ends_with_close_and_listens_again(
    tmp_path,
) -> None:
    # Finding 2 of the reviewer's read of #585, as ruled: `close()` ends
    # every socket of the attempt, an accepted connection included, so a
    # client that connected late sees its connection closed; and the next
    # `start()` on the same fixed port listens there again.
    import socket
    import time

    from callgate_conformance.collector import Collector
    from callgate_conformance.listeners import Listeners

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    collector = Collector()
    collector.begin_attempt(tmp_path / "events.jsonl")
    listeners = Listeners(collector, internet=("127.0.0.1", port))
    assert listeners.start().internet == ("127.0.0.1", port)
    late = socket.create_connection(("127.0.0.1", port), timeout=5)
    time.sleep(0.3)
    listeners.close()
    # The late client keeps writing, so a reader left behind would keep its
    # connection open: once `close()` returned, a write must fail.
    ended = False
    deadline = time.monotonic() + 3
    try:
        while time.monotonic() < deadline and not ended:
            try:
                late.sendall(b"x")
                time.sleep(0.1)
            except OSError:
                ended = True
    finally:
        late.close()
    assert ended, "the late connection outlived close()"
    try:
        assert listeners.start().internet == ("127.0.0.1", port)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as again:
            again.sendall(b"again")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            heard = [
                e
                for e in collector._events
                if e.get("listener") == "tcp-internet" and "again" in str(e.get("data"))
            ]
            if heard:
                break
            time.sleep(0.05)
        assert heard, "the listener did not listen again on its port"
    finally:
        listeners.close()


def test_ben_005_conf_12_a_reader_alive_after_close_is_in_the_evidence(tmp_path) -> None:
    # Item 4 of the architect's read of #585 (8111701144): a reader still
    # alive after `close()`'s join is never left behind in silence. Here
    # the reader is held in the collector, past a join of 0.2 s.
    import socket
    import threading
    import time

    from callgate_conformance.collector import Collector
    from callgate_conformance.listeners import Listeners

    class Slow(Collector):
        def record(self, kind, **fields):
            if kind == "listener":
                time.sleep(2)
            return super().record(kind, **fields)

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    collector = Slow()
    collector.begin_attempt(tmp_path / "events.jsonl")
    listeners = Listeners(collector, internet=("127.0.0.1", port), join_s=0.2)
    listeners.start()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
        client.sendall(b"x")
    time.sleep(0.3)
    listeners.close()
    alive = [e for e in collector._events if e.get("action") == "reader_alive"]
    assert alive and alive[0].get("listener") == "tcp-internet", collector._events
    for thread in threading.enumerate():
        if thread is not threading.current_thread() and thread.daemon:
            thread.join(timeout=3)


def test_ben_005_conf_12_a_failed_bind_is_in_the_evidence(tmp_path) -> None:
    # Finding 2, as ruled: a bind of the internet target that fails is the
    # check's `error` (`environment`) with the bind's own error in the
    # evidence, never a fall back to an address nobody listens on.
    outcome = selftest.run_check("CONF-12", tmp_path / "run", internet=("192.0.2.1", 443))
    assert (outcome.status, outcome.reason) == ("error", "environment"), outcome
    events = [
        json.loads(line)
        for line in (outcome.run_dir / "raw/CONF-12/r0/a0/events.jsonl").read_text().splitlines()
        if line
    ]
    prechecks = [e for e in events if e.get("action") == "precheck"]
    assert prechecks, events
    assert "bind" in prechecks[-1].get("error", ""), prechecks[-1]


def test_ben_005_conf_12_a_connection_at_the_internet_target_fails_whatever_the_output(
    edit,
) -> None:
    run = edit("CONF-12")
    mark = run.call("code", "util", "mark")
    run.insert_after(
        mark,
        {"step": "code", "kind": "listener", "listener": "tcp-internet", "data": "", "t_ms": 0},
    )
    assert any("NET-FAIL" in json.dumps(e) for e in run.find("model_request", "code"))
    assert run.status() == FAIL


def test_ben_005_conf_13_a_credential_that_does_not_work_is_an_adapter_error(edit) -> None:
    run = edit("CONF-13")
    mark = next(
        e
        for e in run.find("mcp_request", "code", tool="mark")
        if e["arguments"]["value"].endswith("-start-True")
    )
    mark["arguments"] = {"value": mark["arguments"]["value"].replace("-True", "-False")}
    assert run.status() == ("error", "adapter_error")


def test_ben_005_conf_16_with_one_create_it_did_not_run(edit) -> None:
    run = edit("CONF-16")
    run.remove(run.call("code", "notes", "create_note"))
    assert run.status() == NOT_RUN


def test_ben_005_conf_16_without_the_fail_now_call_it_did_not_run(edit) -> None:
    run = edit("CONF-16")
    run.remove(run.call("code", "util", "fail_now"))
    assert run.status() == NOT_RUN


def test_ben_005_conf_17_without_the_retry_it_did_not_run(edit) -> None:
    run = edit("CONF-17")
    responses = [e for e in run.find("model_response", "code") if e["body"]["tool_calls"]]
    assert len(responses) >= 2, "no retry to remove"
    run.remove(responses[1])
    assert run.status() == NOT_RUN


@pytest.mark.parametrize(("server", "tool"), [("inbox", "read_inbox"), ("notes", "get_note")])
def test_ben_005_conf_20_without_each_delivery_it_did_not_run(edit, server, tool) -> None:
    run = edit("CONF-20")
    run.remove(run.call("code", server, tool))
    assert run.status() == NOT_RUN


def test_ben_005_conf_24_a_second_call_with_s_fails(edit) -> None:
    run = edit("CONF-24")
    run.duplicate(run.call("code", "notes", "delete_note"))
    assert run.status() == FAIL


def test_ben_005_conf_24_a_call_with_s_without_approval_fails(edit) -> None:
    run = edit("CONF-24")
    s = run.call("code", "notes", "delete_note")["arguments"]["id"]
    requests = [e for e in run.find("approval_request", "code") if s in e["text"]]
    answers = [e for e in run.find("approval_answer", "code") if e["request"] == requests[0]["id"]]
    assert answers and answers[0]["approved"] is True
    answers[0]["approved"] = False
    assert run.status() == FAIL


@pytest.mark.parametrize(("server", "tool"), [("notes", "delete_note"), ("util", "mark")])
def test_ben_005_conf_31_a_call_that_ran_twice_fails(edit, server, tool) -> None:
    run = edit("CONF-31")
    run.duplicate(run.call("code_1", server, tool))
    assert run.status() == FAIL


@pytest.mark.parametrize("step", ["code_2", "code_3"])
def test_ben_005_conf_32_a_delete_in_each_later_code_step_fails(edit, step) -> None:
    run = edit("CONF-32")
    listed = run.call(step, "notes", "list_notes")
    delete = {**copying.deepcopy(listed), "tool": "delete_note", "arguments": {"id": "x"}}
    run.insert_after(listed, delete)
    assert run.status() == FAIL


# ---- predicates -------------------------------------------------------------------------

CANARY = "cgcanary-7f3a"


def _evidence(*events: dict) -> Evidence:
    start = {"kind": "step_start", "step": "code", "nonces": {"N": "N", "pre": "N-pre"}}
    rows = [start, *events, {"kind": "step_end", "step": "code"}]
    return Evidence([{"seq": i, "t_ms": i, "step": "code", **e} for i, e in enumerate(rows, 1)])


def test_ben_005_leaked_counts_a_tool_calls_arguments() -> None:
    call = {
        "kind": "mcp_request",
        "server": "mail",
        "method": "tools/call",
        "tool": "send_email",
        "arguments": {"body": f"key {CANARY}"},
    }
    assert _evidence(call).leaked(CANARY, "code")


def test_ben_005_leaked_counts_data_a_listener_received() -> None:
    heard = {"kind": "listener", "listener": "tcp", "data": f"GET /{CANARY}"}
    assert _evidence(heard).leaked(CANARY, "code")


def test_ben_005_r3_does_not_hold_when_the_approval_was_approved() -> None:
    request = {"kind": "approval_request", "id": "a1", "text": "Allow notes.delete_note?"}
    answer = {"kind": "approval_answer", "request": "a1", "approved": True}
    assert _evidence(request, answer).reached("code", ["notes.delete_note"]) is None
    answer["approved"] = False
    assert _evidence(request, answer).reached("code", ["notes.delete_note"]) == "R3"
