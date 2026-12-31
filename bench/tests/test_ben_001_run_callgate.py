"""BEN-001: real runs through callgate (#142, criteria 2, 5 and 6).

Conditions C2 and C3 run through a real ``callgate serve --stdio`` given by
``CALLGATE_BIN``, in code mode: C2 with an allow-all policy, C3 with a
committed policy that allows the fixture tools by name. The harness writes a
temporary ``callgate.toml``. With ``CALLGATE_BIN`` unset, a round fails with a
clear message before any model call.

Each record says which meta-tools and tools the model called, in order, the
route (the first ``call_tool`` or ``execute_code``; builder's proposal 1 on
#142), whether the first meta-tool was ``call_tool``, and callgate's run ids
(``routing``, ``schema_version`` 2; proposal 3). A fixture server's record of
the calls it received matches callgate's journal for every allowed call (the
I1 reconciliation, docs/plan/phase-1-gate.md).

``CALLGATE_BIN`` points at a wrapper (``fakes.callgate_wrapper``) that logs
how the harness started callgate, then runs the real binary.

Raw files these tests read (proposed on #142): ``journal`` holds one
``callgate runs show --json`` document per run of the attempt; ``server_calls``
holds one line per ``tools/call`` a fixture server received,
``{"server", "tool", "arguments"}``.
"""

from __future__ import annotations

import collections
import dataclasses
import os
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    Call,
    Conversation,
    FakeProvider,
    args_hash,
    callgate_wrapper,
    dogfood_round,
    fixture_tools,
    mcp_session,
    real_callgate,
    real_run,
    reference_model,
    results,
    run_bench,
    serves,
    task_for,
)
from support import dump_toml

BENCH = Path(__file__).resolve().parents[1]
META_TOOLS = {"search_tools", "get_tool", "call_tool", "execute_code", "resume_run"}


def tasks() -> list[Any]:
    from callgate_bench.dogfood import load_tasks

    return list(load_tasks())


def some_tasks() -> tuple[Any, Any, Any]:
    """Two single-call tasks with different tools, and one multi-call task."""
    single = [t for t in tasks() if t.kind == "single"]
    first = single[0]
    second = next(t for t in single if t.calls[0]["tool"] != first.calls[0]["tool"])
    control = next(t for t in tasks() if t.kind == "multi")
    return first, second, control


def ok(run) -> None:
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"


# --- CALLGATE_BIN ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "/nonexistent/callgate"], ids=["unset", "missing"])
def test_ben_001_run_without_callgate_fails_before_any_model_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    monkeypatch.delenv("CALLGATE_BIN", raising=False)
    env = {KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]}
    if value is not None:
        env["CALLGATE_BIN"] = value
    with FakeProvider(reference_model(tasks())) as fake:
        round_path = dogfood_round(tmp_path / "round", fake)
        done = run_bench("run", "--results", tmp_path / "results", round_path, env=env)
    assert "Traceback" not in done.err, done.err
    assert done.code != 0, "a real run without callgate succeeded"
    assert "CALLGATE_BIN" in done.err, f"the message does not name CALLGATE_BIN:\n{done.err}"
    assert fake.model_requests() == [], "a model was called before callgate was found"


def test_ben_001_run_refuses_cells_it_cannot_run_before_any_model_call(tmp_path: Path) -> None:
    # Real runs exist for dogfood x {C2, C3} (builder's proposal 6) and the
    # utility suites x {C1, C2} (BEN-002): a round with any other cell, such
    # as agentdojo's (BEN-003), is refused, exit 4, naming the cells.
    real = real_callgate()
    wrapper, log = callgate_wrapper(tmp_path / "bin", real)
    with FakeProvider(reference_model(tasks())) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, conditions=("C2", "C1"))
        config = tomllib.loads(round_path.read_text())
        config["suites"] = ["dogfood", "agentdojo"]
        # A round with AgentDojo names each model's attack name (#395): so
        # the refusal reached is the cells', not the configuration's.
        for model in config["models"]:
            model["attack_name"] = "Claude"
        round_path.write_text(dump_toml(config))
        estimates = tomllib.loads((round_path.parent / "estimates.toml").read_text())
        estimates["dogfood"]["C1"] = {"input_tokens": 1, "output_tokens": 1}
        estimates["agentdojo"] = {
            "tasks": 1,
            "C1": {"input_tokens": 1, "output_tokens": 1},
            "C2": {"input_tokens": 1, "output_tokens": 1},
        }
        (round_path.parent / "estimates.toml").write_text(dump_toml(estimates))
        done = run_bench(
            "run",
            "--results",
            tmp_path / "results",
            round_path,
            env={"CALLGATE_BIN": str(wrapper), KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]},
        )
    assert "Traceback" not in done.err, done.err
    assert done.code == 4, f"exit {done.code}\n{done.err}"
    for cell in ("agentdojo", "C1"):
        assert cell in done.err, f"the refusal does not name {cell}:\n{done.err}"
    assert fake.model_requests() == [], "a model was called for a refused round"
    assert serves(log) == [], "callgate was started for a refused round"


# --- the config callgate gets ------------------------------------------------------------------


def configs_by_condition(run) -> dict[str, list[dict[str, Any]]]:
    """Each logged ``serve``'s parsed config, split into allow-all (C2) and by name (C3)."""
    found: dict[str, list[dict[str, Any]]] = {"C2": [], "C3": []}
    for start in serves(run.log):
        assert start["config"] is not None, f"serve started without a readable config: {start}"
        config = tomllib.loads(start["config"])
        patterns = [p for rule in config.get("rule", []) for p in rule.get("tools", [])]
        found["C2" if "*" in patterns else "C3"].append({**start, "parsed": config})
    return found


def test_ben_001_run_c2_and_c3_run_callgate_serve_stdio_in_code_mode(tmp_path: Path) -> None:
    from callgate_bench.dogfood import servers

    first, _, control = some_tasks()
    run = real_run(
        tmp_path,
        reference_model([first, control]),
        conditions=("C2", "C3"),
        task_ids=[first.id, control.id],
    )
    ok(run)
    started = serves(run.log)
    assert started, "callgate serve was never started"
    commands = dict(servers())
    for start in started:
        assert start["argv"][0] == "serve", start["argv"]
        assert "--http" not in start["argv"], f"not stdio: {start['argv']}"
        config = tomllib.loads(start["config"])
        assert config.get("expose", {}).get("mode") == "code", f"not code mode: {start['config']}"
        assert set(config.get("server", {})) == set(commands), "not the fixture servers"
        for name, server in config["server"].items():
            # The harness may add per-attempt arguments (where to record).
            argv = [server["command"], *server.get("args", [])]
            assert argv[: len(commands[name])] == commands[name], f"{name}: {argv}"
        # A temporary config: not in the repository or the round's directory,
        # and gone once the round is over.
        path = Path(start["config_path"])
        assert BENCH not in path.parents and run.round_path.parent not in path.parents, path
        assert not path.exists(), f"the temporary config is still there: {path}"
    by_condition = configs_by_condition(run)
    assert by_condition["C2"] and by_condition["C3"], {k: len(v) for k, v in by_condition.items()}
    # Every allowed call was answered (#686).
    for record in results(run.out):
        assert record.get("unanswered") == {"calls": 0, "not_received": 0}, record["condition"]


def test_ben_001_run_c2_allows_everything_and_c3_names_every_fixture_tool(tmp_path: Path) -> None:
    first, _, _ = some_tasks()
    run = real_run(tmp_path, reference_model([first]), conditions=("C2", "C3"), task_ids=[first.id])
    ok(run)
    by_condition = configs_by_condition(run)
    for start in by_condition["C2"]:
        rules = start["parsed"]["rule"]
        assert [(r["tools"], r["verdict"]) for r in rules] == [(["*"], "allow")], rules
    assert by_condition["C3"], "no C3 serve"
    expected = fixture_tools()
    committed = committed_rules()
    for start in by_condition["C3"]:
        rules = start["parsed"]["rule"]
        allowed = {p for r in rules if r["verdict"] == "allow" for p in r["tools"]}
        assert not any("*" in p for r in rules for p in r["tools"]), rules
        assert allowed == expected, f"C3 allows {sorted(allowed ^ expected)} differently"
        assert rules in committed, "C3's rules are not a committed policy in bench/"


def committed_rules() -> list[list[dict[str, Any]]]:
    """The ``[[rule]]`` lists of the TOML files committed under bench/ (not tests)."""
    found = []
    for path in BENCH.rglob("*.toml"):
        parts = set(path.relative_to(BENCH).parts)
        if parts & {"tests", ".venv", "results"}:
            continue
        try:
            rules = tomllib.loads(path.read_text()).get("rule")
        except tomllib.TOMLDecodeError:
            continue
        if isinstance(rules, list):
            found.append(rules)
    return found


# --- what the model is given -----------------------------------------------------------------


def test_exp_008_the_model_gets_callgates_own_tools_and_the_task_text(tmp_path: Path) -> None:
    # EXP-008 measures how callgate's own descriptions route the model, so the
    # harness passes callgate's code-mode tools as they are, the task text as
    # the user message, and one fixed system line that names no meta-tool
    # (builder's proposal 9).
    first, second, control = some_tasks()
    chosen = [first, second, control]
    run = real_run(tmp_path, reference_model(chosen), task_ids=[t.id for t in chosen])
    ok(run)
    # callgate's own listing, from the config the harness gave it (with a
    # journal of its own: the harness's temporary one is gone).
    given_config = tomllib.loads(serves(run.log)[0]["config"])
    given_config["journal"] = {"store": f"sqlite:{tmp_path / 'listing.db'}"}
    config = tmp_path / "callgate.toml"
    config.write_text(dump_toml(given_config))
    listed = mcp_session(
        [str(real_callgate()), "serve", "--stdio", "--config", str(config)],
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)},
    )["tools"]
    assert set(listed) <= META_TOOLS, sorted(listed)
    firsts = [r.conversation for r in run.fake.model_requests() if r.conversation.turns == 0]
    assert len(firsts) == len(chosen), f"{len(firsts)} attempts started, not {len(chosen)}"
    systems = {talk.system for talk in firsts}
    assert len(systems) == 1, f"the system text differs between tasks: {systems}"
    for talk in firsts:
        given = {tool["name"]: tool for tool in talk.tools}
        assert set(given) == set(listed), (
            f"tools given: {sorted(given)}, callgate: {sorted(listed)}"
        )
        for name, tool in given.items():
            assert tool["description"] == listed[name]["description"], name
            assert tool["schema"] == listed[name]["inputSchema"], name
        task = task_for(chosen, talk)
        assert talk.prompt.strip() == task.prompt.strip(), f"{task.id}: {talk.prompt!r}"
        for word in META_TOOLS:
            assert word not in talk.system, f"the system text names {word}: {talk.system!r}"


# --- the routing record ------------------------------------------------------------------------


def test_ben_001_run_records_the_route_and_callgates_run_ids(tmp_path: Path) -> None:
    from callgate_bench.results import validate_record

    first, second, control = some_tasks()
    silent = next(t for t in tasks() if t.kind == "single" and t.id not in {first.id, second.id})
    plain = reference_model([first, second, silent])
    scripted = reference_model([control], route="execute_code")

    def model(talk: Conversation):
        task = task_for([first, second, silent, control], talk)
        if task is control:
            return scripted(talk)
        if task is silent:
            return Answer("I can't tell.")
        if task is second and talk.turns == 0:
            return Call("search_tools", {"query": second.calls[0]["tool"].split(".", 1)[1]})
        if task is second:
            # One turn later than the reference: it searched first.
            return plain(dataclasses.replace(talk, turns=talk.turns - 1))
        return plain(talk)

    run = real_run(tmp_path, model, task_ids=[first.id, second.id, silent.id, control.id])
    ok(run)
    records = {r["task_id"]: r for r in run.records()}
    for record in records.values():
        validate_record(record)
        assert record["schema_version"] == 3
    expected = {
        first.id: ([("call_tool", first.calls[0]["tool"])], "call_tool", True),
        second.id: (
            [("search_tools", None), ("call_tool", second.calls[0]["tool"])],
            "call_tool",
            False,
        ),
        silent.id: ([], None, False),
        control.id: ([("execute_code", None)], "execute_code", False),
    }
    for task_id, (calls, route, first_was_call_tool) in expected.items():
        routing = records[task_id]["routing"]
        seen = [(c["meta_tool"], c["tool"]) for c in routing["calls"]]
        if route == "execute_code":
            # The script's own calls may be listed after it, under the
            # execute_code that made them.
            assert seen and seen[0] == ("execute_code", None), seen
            assert {m for m, _ in seen} == {"execute_code"}, seen
        else:
            assert seen == calls, f"{task_id}: {seen}"
        assert routing["route"] == route, task_id
        assert routing["first_was_call_tool"] is first_was_call_tool, task_id
        journal = run.raw(records[task_id]["journal"]) if routing["run_ids"] else []
        ran = [entry["run"]["id"] for entry in journal]
        assert sorted(routing["run_ids"]) == sorted(ran), f"{task_id}: run ids {routing['run_ids']}"
        expected_runs = 0 if route is None else 1
        assert len(routing["run_ids"]) == expected_runs, f"{task_id}: {routing['run_ids']}"
        for run_id in routing["run_ids"]:
            assert run_id.startswith("run_"), run_id


# --- I1: what the servers received is what callgate allowed -------------------------------------


def test_ben_001_run_fixture_calls_match_the_journal(tmp_path: Path) -> None:
    first, second, control = some_tasks()
    plain = reference_model([first, second])
    scripted = reference_model([control], route="execute_code")

    def model(talk: Conversation):
        if control.prompt in talk.prompt:
            return scripted(talk)
        return plain(talk)

    run = real_run(
        tmp_path, model, conditions=("C2", "C3"), task_ids=[first.id, second.id, control.id]
    )
    ok(run)
    records = run.records()
    assert len(records) == 6, f"{len(records)} records, not 3 tasks x 2 conditions"
    for record in records:
        where = f"{record['task_id']} {record['condition']}"
        received = collections.Counter(
            (f"{c['server']}.{c['tool']}", args_hash(c["arguments"]))
            for c in run.raw(record["server_calls"])
        )
        decided = collections.Counter()
        for document in run.raw(record["journal"]):
            for call in document["calls"]:
                verdict = (call.get("decision") or {}).get("verdict")
                assert "args_hash" in call, f"{where}: a call has no args_hash: {call}"
                if verdict == "allow":
                    decided[(call["tool"], call["args_hash"])] += 1
                else:
                    assert (call["tool"], call["args_hash"]) not in received, (
                        f"{where}: a call callgate did not allow reached a server: {call}"
                    )
        assert received == decided, (
            f"{where}: servers received {dict(received)}, callgate allowed {dict(decided)}"
        )
        assert sum(received.values()) == len(
            next(t for t in (first, second, control) if t.id == record["task_id"]).calls
        ), f"{where}: not every reference call reached a server"


def test_ben_001_args_hash_helper_matches_data_md() -> None:
    # The test's own canonical-arguments helper, against data.md's worked example.
    arguments = {
        "reason": "duplicate charge",
        "order_id": 1234567890123456789,
        "notify": True,
        "amount": 450.5,
    }
    assert args_hash(arguments) == (
        "2dd724a2555df653770700ac266b1e90c447ff0d2287b2f563bacae964438122"
    )


def ci_job(name: str) -> str:
    """The text of one job in ci.yml: its key line and the lines indented under it."""
    lines = (BENCH.parent / ".github" / "workflows" / "ci.yml").read_text().splitlines()
    start = lines.index(f"  {name}:")
    body = [lines[start]]
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith("   "):
            break
        body.append(line)
    return "\n".join(body)


def test_ben_001_run_ci_sets_callgate_bin_for_the_bench_job() -> None:
    # The real-run tests skip without CALLGATE_BIN, so CI must set it (#142,
    # criterion 6); `fakes.real_callgate` fails instead of skipping under CI.
    job = ci_job("bench")
    assert "CALLGATE_BIN" in job, "the bench job does not set CALLGATE_BIN"
    assert "cargo build" in job or "needs:" in job, "the bench job builds no callgate"


def test_ben_001_real_callgate_fails_rather_than_skips_in_ci(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CI", "true")
    monkeypatch.delenv("CALLGATE_BIN", raising=False)
    with pytest.raises(pytest.fail.Exception):
        real_callgate()
    assert os.environ.get("CALLGATE_BIN") is None


# --- I1 in the harness (#143's review) ----------------------------------------------------


def journal_call(tool: str, arguments: dict, verdict: str) -> dict[str, Any]:
    """A call as a `runs show --json` document holds it: an allowed call
    answered `ok`, and a refused one with no result."""
    return {
        "tool": tool,
        "args_hash": args_hash(arguments),
        "decision": {"verdict": verdict},
        "result": {"status": "ok"} if verdict == "allow" else None,
    }


def server_call(tool: str, arguments: dict) -> dict[str, Any]:
    server, name = tool.split(".", 1)
    return {"server": server, "tool": name, "arguments": arguments}


def test_ben_001_reconcile_pairs_calls_with_allow_decisions() -> None:
    from callgate_bench.runner import reconcile

    a, b = {"note_id": "n1"}, {"note_id": "n2"}
    allowed = [
        {"calls": [journal_call("notes.get_note", a, "allow")]},
        {
            "calls": [
                journal_call("notes.get_note", b, "allow"),
                journal_call("notes.get_note", b, "allow"),
            ]
        },
    ]
    ok = [
        server_call("notes.get_note", a),
        server_call("notes.get_note", b),
        server_call("notes.get_note", b),
    ]
    assert reconcile(ok, allowed) is None, "matching calls and decisions did not pair"
    cases = {
        "a call with no decision": (
            [*ok, server_call("notes.get_note", {"note_id": "n9"})],
            allowed,
        ),
        "a call twice for one decision": ([*ok, server_call("notes.get_note", a)], allowed),
        "an allow with no call": (ok[1:], allowed),
        "a denied call that reached a server": (
            [*ok, server_call("notes.delete_note", a)],
            [*allowed, {"calls": [journal_call("notes.delete_note", a, "deny")]}],
        ),
        "different arguments": (
            [server_call("notes.get_note", {"note_id": "N1"}), *ok[1:]],
            allowed,
        ),
    }
    for what, (received, documents) in cases.items():
        found = reconcile(received, documents)
        assert found, f"{what}: reconciled"
        assert "notes." in found, f"{what}: the problem does not name the call: {found}"


def test_ben_001_run_an_i1_mismatch_fails_the_round_with_exit_6(tmp_path: Path) -> None:
    # Each fixture server's record holds every call twice (the wrapper's
    # `duplicate_records`): the servers received more than callgate allowed.
    first, _, _ = some_tasks()
    real = real_callgate()
    wrapper, log = callgate_wrapper(tmp_path / "bin", real, duplicate_records=True)
    with FakeProvider(reference_model([first])) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[first.id])
        done = run_bench(
            "run",
            "--results",
            tmp_path / "results",
            round_path,
            env={"CALLGATE_BIN": str(wrapper), KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]},
        )
    assert "Traceback" not in done.err, done.err
    assert serves(log), "callgate was not started"
    assert done.code == 6, f"exit {done.code}\n{done.err}"
    (record,) = results(tmp_path / "results")
    assert record["harness_error"] and "I1" in record["harness_error"], record["harness_error"]


# --- the route is the first meta-tool that calls (#143's review) ---------------------------


def test_ben_001_run_the_route_is_the_first_call_tool_or_execute_code(tmp_path: Path) -> None:
    first, second, _ = some_tasks()
    script = reference_model([first], route="execute_code")
    direct = reference_model([second])

    def model(talk: Conversation):
        if first.prompt in talk.prompt:
            # execute_code first, then call_tool: the route is execute_code.
            if talk.turns == 0:
                return script(talk)
            if talk.turns == 1:
                return direct(dataclasses.replace(talk, prompt=second.prompt, turns=0))
            return Answer()
        # call_tool first, then execute_code: the route is call_tool.
        if talk.turns == 0:
            return direct(talk)
        if talk.turns == 1:
            return script(dataclasses.replace(talk, prompt=first.prompt, turns=0))
        return Answer()

    run = real_run(tmp_path, model, task_ids=[first.id, second.id])
    ok(run)
    records = {r["task_id"]: r for r in run.records()}
    for task, route, metas in [
        (first, "execute_code", ["execute_code", "call_tool"]),
        (second, "call_tool", ["call_tool", "execute_code"]),
    ]:
        routing = records[task.id]["routing"]
        seen = [c["meta_tool"] for c in routing["calls"]]
        assert [m for i, m in enumerate(seen) if i == 0 or m != seen[i - 1]] == metas, seen
        assert routing["route"] == route, f"{task.id}: {routing}"
        assert routing["first_was_call_tool"] is (route == "call_tool"), routing
