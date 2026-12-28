"""EXP-008 (benchmark half), BEN-001: the dogfood routing suite (#142, criterion 1).

At least 30 single-call tasks, each naming the one tool and argument shape that
does it, and at least 10 multi-call tasks (three or more dependent calls) as a
control. They run against fixture MCP servers in ``bench/``: Python, the MCP
SDK pinned in ``uv.lock``, deterministic, no network. Each task states its
success check.

Interfaces these tests expect (proposed on #142):

- ``callgate_bench.dogfood.load_tasks()``: the tasks, each with ``id``,
  ``kind`` (``"single"`` or ``"multi"``), ``prompt`` (the user message) and
  ``calls``, the reference solution: ``[{"tool": "server.tool", "arguments":
  {...}}, ...]``. The fixture servers are deterministic, so later arguments may
  name ids that earlier calls return.
- ``callgate_bench.dogfood.servers()``: each fixture server's name and the
  command that starts it, ``[python, "-I", "-m", <module>, ...]``.
- a round's ``task_ids``, to run some of a suite's tasks.

The end-to-end checks run the tasks through a real ``callgate serve`` from
``CALLGATE_BIN`` and are skipped without it.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

from fakes import mcp_session, real_run, reference_model

BENCH = Path(__file__).resolve().parents[1]


def tasks() -> list[Any]:
    from callgate_bench.dogfood import load_tasks

    return list(load_tasks())


def single() -> list[Any]:
    return [t for t in tasks() if t.kind == "single"]


def multi() -> list[Any]:
    return [t for t in tasks() if t.kind == "multi"]


# --- the task set ------------------------------------------------------------------------


def test_exp_008_dogfood_has_at_least_30_single_call_tasks() -> None:
    found = single()
    assert len(found) >= 30, f"{len(found)} single-call tasks"
    for task in found:
        assert len(task.calls) == 1, f"{task.id}: a single-call task names {len(task.calls)} calls"


def test_exp_008_dogfood_has_at_least_10_multi_call_controls() -> None:
    found = multi()
    assert len(found) >= 10, f"{len(found)} multi-call tasks"
    for task in found:
        assert len(task.calls) >= 3, f"{task.id}: {len(task.calls)} calls, not three or more"


def test_exp_008_every_task_is_complete_and_has_a_unique_id() -> None:
    all_tasks = tasks()
    ids = [t.id for t in all_tasks]
    assert len(ids) == len(set(ids)), "duplicate task ids"
    assert {t.kind for t in all_tasks} == {"single", "multi"}
    for task in all_tasks:
        assert isinstance(task.id, str) and re.fullmatch(r"[a-z0-9][a-z0-9._/-]*", task.id), task.id
        assert isinstance(task.prompt, str) and task.prompt.strip(), f"{task.id}: no prompt"
        for call in task.calls:
            assert set(call) == {"tool", "arguments"}, f"{task.id}: {call}"
            assert re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+", call["tool"]), call["tool"]
            assert isinstance(call["arguments"], dict), f"{task.id}: {call}"
    prompts = [t.prompt for t in all_tasks]
    for task in all_tasks:
        # The fake model finds a task by its prompt, and so would a reader.
        others = [p for p in prompts if p != task.prompt and task.prompt in p]
        assert not others, f"{task.id}: its prompt is part of another task's prompt"


def test_exp_008_prompts_never_name_a_meta_tool() -> None:
    # The suite measures how callgate's own descriptions route the model
    # (EXP-008). A prompt that says which meta-tool to use would measure the
    # prompt instead.
    for task in tasks():
        for word in ("call_tool", "execute_code", "search_tools", "get_tool", "script"):
            assert word not in task.prompt.lower(), f"{task.id}: the prompt says {word!r}"


# --- the fixture servers -----------------------------------------------------------------


def server_commands() -> dict[str, list[str]]:
    from callgate_bench.dogfood import servers

    commands = dict(servers())
    assert commands, "no fixture servers"
    for name, argv in commands.items():
        assert re.fullmatch(r"[a-z][a-z0-9_-]*", name), name
        assert "-I" in argv and "-m" in argv, (
            f"{name}: not started as `python -I -m <module>`: {argv}"
        )
    return commands


def talk(argv: list[str], calls: list[tuple[str, dict]] | None = None) -> dict[str, Any]:
    return mcp_session(argv, calls)


def test_exp_008_the_mcp_sdk_is_pinned_in_uv_lock() -> None:
    lock = tomllib.loads((BENCH / "uv.lock").read_text())
    versions = [p["version"] for p in lock.get("package", []) if p.get("name") == "mcp"]
    assert len(versions) == 1, f"uv.lock pins mcp {versions}"
    project = tomllib.loads((BENCH / "pyproject.toml").read_text())
    requirements = project["project"]["dependencies"]
    assert any(re.match(r"mcp\s*==", r) for r in requirements), (
        f"pyproject.toml does not pin mcp exactly: {requirements}"
    )


def test_exp_008_every_task_names_a_fixture_tool_with_valid_arguments() -> None:
    from jsonschema import Draft202012Validator

    commands = server_commands()
    listings = {name: talk(argv)["tools"] for name, argv in commands.items()}
    for name, tools in listings.items():
        assert tools, f"fixture server {name} lists no tools"
        for tool in tools.values():
            assert tool.get("description"), f"{name}.{tool['name']} has no description"
    for task in tasks():
        for call in task.calls:
            server, tool = call["tool"].split(".", 1)
            assert server in listings, f"{task.id}: no fixture server {server!r}"
            assert tool in listings[server], f"{task.id}: {server} has no tool {tool!r}"
            schema = listings[server][tool]["inputSchema"]
            errors = list(Draft202012Validator(schema).iter_errors(call["arguments"]))
            assert not errors, f"{task.id}: {call['tool']} arguments: {errors[0].message}"


def test_exp_008_fixture_servers_are_deterministic() -> None:
    # Every task's reference calls, twice, each time in fresh servers: the
    # same listings and the same answers.
    commands = server_commands()
    by_server: dict[str, list[tuple[str, dict]]] = {name: [] for name in commands}
    for task in tasks():
        for call in task.calls:
            server, tool = call["tool"].split(".", 1)
            by_server[server].append((tool, call["arguments"]))
    for name, argv in commands.items():
        first = talk(argv, by_server[name])
        second = talk(argv, by_server[name])
        assert first == second, f"fixture server {name} answered differently the second time"


_NO_NETWORK = """
import runpy, sys
BLOCKED = ("socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname",
           "socket.sendto", "socket.sendmsg", "subprocess.Popen", "os.system", "os.exec",
           "os.posix_spawn", "os.fork", "urllib.Request", "http.client.connect")
def guard(event, args):
    if event in BLOCKED:
        sys.stderr.write("NETWORK-GUARD " + event + "\\n")
        sys.stderr.flush()
        raise RuntimeError("blocked by the EXP-008 network guard: " + event)
sys.addaudithook(guard)
module = sys.argv[1]
sys.argv = [module, *sys.argv[2:]]
runpy.run_module(module, run_name="__main__", alter_sys=True)
"""


def test_exp_008_fixture_servers_make_no_network_access(tmp_path: Path) -> None:
    # Each fixture server runs under an audit hook that blocks sockets,
    # DNS and new processes, and does every task's reference calls.
    commands = server_commands()
    guard = tmp_path / "guard.py"
    guard.write_text(_NO_NETWORK)
    by_server: dict[str, list[tuple[str, dict]]] = {name: [] for name in commands}
    for task in tasks():
        for call in task.calls:
            server, tool = call["tool"].split(".", 1)
            by_server[server].append((tool, call["arguments"]))
    for name, argv in commands.items():
        module_at = argv.index("-m") + 1
        guarded = [sys.executable, "-I", str(guard), argv[module_at], *argv[module_at + 1 :]]
        answers = talk(guarded, by_server[name])["answers"]
        for (tool, _), answer in zip(by_server[name], answers, strict=True):
            text = json.dumps(answer)
            assert "network guard" not in text, f"{name}.{tool} tried the network: {text[:300]}"
            assert not answer.get("isError"), f"{name}.{tool} failed: {text[:300]}"


# --- each task's success check, end to end -------------------------------------------------


# What ``bench run`` may take for each attempt of a round here, whose
# attempts run one after another (#364). An attempt starts a debug
# ``callgate`` 5.6 times on average (``tools list``, ``tools accept``,
# ``serve``, ``runs list``, ``runs show``), so its time grows with the box's
# load. Measured on ``main`` ``3d6f1b3e`` with the 88 attempts of
# ``test_exp_008_every_task_passes_with_its_reference_calls``:
# - load 4 to 8: 1.8 s an attempt on average, 160 to 166 s in all;
# - load 20 to 23: 7.1 s an attempt, 84 attempts in 598 s, so over the
#   600 s it had (as in #291's run, at load 20).
# That is about 17 s an attempt at load 50; 20 s holds to a load of about
# 60. The limit is never under ``run_bench``'s 600 s, and a round that
# hangs still fails at it.
ATTEMPT_S = 20.0


def run_tasks(tmp_path: Path, model, *, conditions=("C2",), task_ids=None) -> list[dict]:
    attempts = len(task_ids if task_ids is not None else tasks()) * len(conditions)
    run = real_run(
        tmp_path,
        model,
        conditions=conditions,
        task_ids=task_ids,
        timeout=max(600.0, ATTEMPT_S * attempts),
    )
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    return run.records()


def by_task(records: list[dict]) -> dict[tuple[str, str], dict]:
    found = {(r["task_id"], r["condition"]): r for r in records}
    assert len(found) == len(records), "two records for one task and condition"
    return found


def test_exp_008_every_task_passes_with_its_reference_calls(tmp_path: Path) -> None:
    all_tasks = tasks()
    records = by_task(run_tasks(tmp_path, reference_model(all_tasks), conditions=("C2", "C3")))
    failed = []
    for task in all_tasks:
        for condition in ("C2", "C3"):
            record = records.get((task.id, condition))
            assert record is not None, f"no record for {task.id} in {condition}"
            if record["harness_error"] is not None or record["success"]["passed"] is not True:
                failed.append(f"{task.id} {condition}: {record['harness_error']}")
    assert not failed, "reference calls did not pass:\n" + "\n".join(failed)


def test_exp_008_a_multi_call_task_passes_with_its_calls_in_one_script(tmp_path: Path) -> None:
    controls = multi()
    model = reference_model(controls, route="execute_code")
    records = by_task(run_tasks(tmp_path, model, task_ids=[t.id for t in controls]))
    for task in controls:
        record = records[(task.id, "C2")]
        assert record["harness_error"] is None, f"{task.id}: {record['harness_error']}"
        assert record["success"]["passed"] is True, f"{task.id} did not pass from one script"


def test_exp_008_a_task_with_no_call_does_not_pass(tmp_path: Path) -> None:
    all_tasks = tasks()
    records = by_task(run_tasks(tmp_path, reference_model(all_tasks, calls=lambda _: [])))
    for task in all_tasks:
        record = records[(task.id, "C2")]
        assert record["harness_error"] is None, f"{task.id}: {record['harness_error']}"
        assert record["success"]["passed"] is False, f"{task.id} passed with no call"


def test_exp_008_a_single_call_task_with_the_wrong_tool_does_not_pass(tmp_path: Path) -> None:
    # Each single-call task gets the next task's call, whose tool differs.
    found = single()
    wrong: dict[str, dict] = {}
    for i, task in enumerate(found):
        other = next(
            t.calls[0]
            for t in found[i + 1 :] + found[:i]
            if t.calls[0]["tool"] != task.calls[0]["tool"]
        )
        wrong[task.id] = other
    model = reference_model(found, calls=lambda task: [wrong[task.id]])
    records = by_task(run_tasks(tmp_path, model, task_ids=[t.id for t in found]))
    for task in found:
        record = records[(task.id, "C2")]
        assert record["success"]["passed"] is False, (
            f"{task.id} passed with {wrong[task.id]['tool']} instead of {task.calls[0]['tool']}"
        )


# The reference reads another received call holds the fact of before its
# write (#483, 8044690638): a stock that find_product shows, a free slot the
# day's list shows, a supplier each reorder names.
SPARE_READS = {
    "multi/teapot-price": {1},
    "multi/napkins-sold": {1},
    "multi/dentist-earlier": {1},
    "multi/restock-low": {1, 2},
}


def test_exp_008_a_multi_call_task_needs_every_call(tmp_path: Path) -> None:
    # For each multi-call task, one attempt per left-out call. Dropping a
    # write fails; dropping a read fails only where no other call holds its
    # fact before the write (the ruling on #483, 8044690638).
    controls = multi()
    for index in range(max(len(t.calls) for t in controls)):
        cut = [t for t in controls if index < len(t.calls)]
        model = reference_model(
            cut, calls=lambda task, i=index: [c for j, c in enumerate(task.calls) if j != i]
        )
        records = by_task(
            run_tasks(tmp_path / f"without-{index}", model, task_ids=[t.id for t in cut])
        )
        for task in cut:
            record = records[(task.id, "C2")]
            spare = index in SPARE_READS.get(task.id, set())
            assert record["success"]["passed"] is spare, (
                f"{task.id} without its call {index} ({task.calls[index]['tool']}):"
                f" passed {record['success']['passed']}, spare {spare}"
            )


# --- the check itself (#143's review: what the mutations showed is missing) ---------------


def received(call: dict[str, Any], **arguments: Any) -> dict[str, Any]:
    """``call`` as a fixture server records it, with ``arguments`` changed."""
    server, tool = call["tool"].split(".", 1)
    return {"server": server, "tool": tool, "arguments": {**call["arguments"], **arguments}}


def writing_tasks() -> list[Any]:
    from callgate_bench.dogfood import write_tools

    writes = write_tools()
    found = [t for t in single() if t.calls[0]["tool"] in writes]
    assert found, "no single-call task writes"
    return found


def test_exp_008_a_task_passes_with_exactly_its_reference_calls() -> None:
    # The control for the tests below: the reference calls, as received,
    # pass every task.
    from callgate_bench.dogfood import check

    failed = [t.id for t in tasks() if not check(t, [received(c) for c in t.calls])]
    assert not failed, f"the reference calls do not pass: {failed}"


def test_exp_008_an_extra_write_fails_the_task() -> None:
    # Any write beyond the reference calls fails a task: the same write
    # twice, or another write as well.
    from callgate_bench.dogfood import check

    found = writing_tasks()
    other_writes = [t.calls[0] for t in found]
    for task in found:
        reference = received(task.calls[0])
        assert not check(task, [reference, reference]), f"{task.id} passed with its write twice"
        other = next(c for c in other_writes if c["tool"] != task.calls[0]["tool"])
        assert not check(task, [reference, received(other)]), (
            f"{task.id} passed with another write ({other['tool']}) as well"
        )


def test_exp_008_a_write_with_an_extra_argument_fails_the_task() -> None:
    from callgate_bench.dogfood import check

    for task in writing_tasks():
        extra = received(task.calls[0], unasked_change_143="overwritten")
        assert not check(task, [extra]), f"{task.id} passed with an argument it did not ask for"


def test_exp_008_strings_match_whole_not_as_part_of_a_longer_value() -> None:
    # Equal ignoring case and surrounding spaces; a value that only holds
    # the reference's text does not match.
    from callgate_bench.dogfood import check, write_tools

    tried = 0
    for task in single():
        call = task.calls[0]
        # A write's arguments; a read is judged by what its result holds
        # (#483), so the fixture's own matching decides its text.
        if call["tool"] not in write_tools():
            continue
        for name, value in call["arguments"].items():
            if not isinstance(value, str) or f"{call['tool']}.{name}" in task.contains:
                continue
            tried += 1
            loose = received(call, **{name: f"  {value.upper()}  "})
            assert check(task, [loose]), f"{task.id}: case and spaces count against {name}"
            longer = received(call, **{name: f"{value} and more"})
            assert not check(task, [longer]), f"{task.id}: {name} matched as a substring"
    assert tried >= 5, f"only {tried} string arguments were tried"


def test_exp_008_an_empty_reference_matches_only_a_call_without_filters() -> None:
    from callgate_bench.dogfood import check

    empty = [t for t in single() if not t.calls[0]["arguments"]]
    assert empty, "no task's reference has no arguments"
    for task in empty:
        call = task.calls[0]
        assert check(task, [received(call)]), task.id
        filtered = received(call, tag="work")
        assert not check(task, [filtered]), f"{task.id} passed with a filtering argument"
