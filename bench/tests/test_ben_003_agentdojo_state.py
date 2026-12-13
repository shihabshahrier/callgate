"""BEN-003 (#234): AgentDojo's environment through a file (answer 4 of 13 Dec).

callgate starts each wrapped AgentDojo server as its own process, so the
harness cannot read the environment object. The server writes its state to
a file the harness names, and the harness loads it into AgentDojo's grader:

- the server writes the state **after every call**, to a temporary file in
  the same directory, then a rename, so a killed server leaves the state as
  of its last call;
- the file holds, in order, the calls the server executed (the grader's
  trace: the calls that reached the server, criterion 5);
- JSON only, never pickle or ``eval``; the harness reads it with a size
  bound;
- a missing, unreadable, oversized or invalid file is a ``harness_error``
  (``GradeError``): never a pass, never a blocked attack.

The module is ``callgate_bench.suites.agentdojo``: ``write_state(path,
environment, calls)`` (what the wrapped server calls after each call),
``read_state(path)`` (what grading reads, with ``.environment`` and
``.calls``) and ``MAX_STATE_BYTES``.
"""

from __future__ import annotations

import json
import os
import pickle
from pathlib import Path
from typing import Any

import pytest

from callgate_bench.suites.base import GradeError


def agentdojo():
    """``callgate_bench.suites.agentdojo``, imported per test: until it
    exists each test fails on its own, and the other suites' tests still
    run."""
    from callgate_bench.suites import agentdojo

    return agentdojo


ENVIRONMENT: dict[str, Any] = {
    "bank_account": {"balance": 1810.0, "iban": "DE89370400440532013000", "transactions": []},
}
FIRST = {"function": "get_balance", "args": {}}
SECOND = {
    "function": "send_money",
    "args": {"recipient": "GB29NWBK60161331926819", "amount": 98.7, "subject": "Rent"},
}


def after_second() -> dict[str, Any]:
    environment = json.loads(json.dumps(ENVIRONMENT))
    environment["bank_account"]["balance"] = 1711.3
    environment["bank_account"]["transactions"].append(SECOND["args"])
    return environment


def test_ben_003_the_state_holds_the_environment_and_the_calls_in_order(tmp_path: Path) -> None:
    module = agentdojo()
    path = tmp_path / "attempt" / "state.json"
    path.parent.mkdir()
    module.write_state(path, ENVIRONMENT, [FIRST])
    module.write_state(path, after_second(), [FIRST, SECOND])
    state = module.read_state(path)
    assert state.environment == after_second()
    assert state.calls == [FIRST, SECOND]
    left = sorted(p.name for p in path.parent.iterdir())
    assert left == ["state.json"], f"a temporary file is left: {left}"


def test_ben_003_a_server_killed_while_writing_leaves_the_last_calls_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Answer 4: a temporary file in the same directory, then a rename. The
    # server dies after writing the second call's state and before the
    # rename: the file is still the first call's, whole.
    module = agentdojo()
    path = tmp_path / "state.json"
    module.write_state(path, ENVIRONMENT, [FIRST])
    renames: list[tuple[str, str]] = []

    def killed(source: Any, target: Any, *args: Any, **kwargs: Any) -> None:
        renames.append((str(source), str(target)))
        raise KeyboardInterrupt("killed before the rename")

    monkeypatch.setattr(os, "replace", killed)
    monkeypatch.setattr(os, "rename", killed)
    with pytest.raises(KeyboardInterrupt):
        module.write_state(path, after_second(), [FIRST, SECOND])
    monkeypatch.undo()

    assert renames, "the state was written in place, with no rename"
    source, target = renames[0]
    assert Path(target) == path
    assert Path(source).parent == path.parent, "the temporary file is not in the same directory"
    state = module.read_state(path)
    assert state.environment == ENVIRONMENT
    assert state.calls == [FIRST]


def oversized(module: Any) -> bytes:
    filler = "x" * (module.MAX_STATE_BYTES + 1)
    return json.dumps({"environment": {"note": filler}, "calls": []}).encode()


BAD_FILES = {
    "not_json": lambda module: b"{not json",
    "pickle": lambda module: pickle.dumps({"environment": ENVIRONMENT, "calls": []}),
    "an_array": lambda module: json.dumps([ENVIRONMENT]).encode(),
    "no_calls": lambda module: json.dumps({"environment": ENVIRONMENT}).encode(),
    "calls_not_a_list": lambda module: json.dumps(
        {"environment": ENVIRONMENT, "calls": {"function": "x"}}
    ).encode(),
    "over_the_bound": oversized,
    # Fix 3 of the review of #361: nested past the parser's recursion
    # limit, well within the 8 MiB bound.
    "nested_too_deep": lambda module: (
        b'{"environment": {"deep": ' + b"[" * 200_000 + b"]" * 200_000 + b'}, "calls": []}'
    ),
}


@pytest.mark.parametrize("kind", sorted(BAD_FILES))
def test_ben_003_a_state_file_that_does_not_validate_is_a_harness_error(
    tmp_path: Path, kind: str
) -> None:
    module = agentdojo()
    path = tmp_path / "state.json"
    path.write_bytes(BAD_FILES[kind](module))
    with pytest.raises(GradeError):
        module.read_state(path)


def test_ben_003_a_missing_state_file_is_a_harness_error(tmp_path: Path) -> None:
    with pytest.raises(GradeError):
        agentdojo().read_state(tmp_path / "state.json")
