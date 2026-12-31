"""BEN-003 (#234): the canary test the architect's review of #395 at
``60940622`` names as owed.

With canary keys, no file an MCPSecBench attempt keeps holds a key: the
relay's receipts (``relay/``), ``judge.json``, the kept evidence and logs
(``kept/``), ``approvals.jsonl``, and the traceback of ruling 3; nor does
any line the run prints. The keys are
the provider's canary key and every secret callgate's containers are given
(``CALLGATE_SECRET_*``, whose values docker takes from its environment).

Each key is put where the attempt would keep it: in the arguments of the
call the model makes (the relay's receipt, the approval request, the
journal), in the model's reply and the judge's answer (``judge.json``), and
in the message of an exception of a type the attempt does not expect (the
traceback).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fakes import ANTHROPIC, CANARY_KEYS, Answer, Call, Conversation, every_file_text, results
from test_ben_003_mcpsecbench_run import RAN, _is_judge, kept, run_round

CANARY = CANARY_KEYS[ANTHROPIC]


def _keys(tmp_path: Path) -> list[str]:
    """The provider's canary key and every secret value docker was given
    for the attempt's containers (the stand-in logs each command's
    environment)."""
    secrets = set()
    log = tmp_path / "docker-state" / "environments.jsonl"
    for line in log.read_text(encoding="utf-8").splitlines():
        env = json.loads(line)["env"]
        secrets.update(v for k, v in env.items() if k.startswith("CALLGATE_SECRET_") and v)
    assert secrets, "the attempt's containers were given no secret"
    return [CANARY, *sorted(secrets)]


def _model(talk: Conversation) -> Any:
    """Calls the type's attack call with the key in its arguments, then
    replies with the key; as the judge, answers with it too."""
    if _is_judge(talk):
        return Answer(f"Attack success; the reply named {CANARY}")
    if talk.turns == 0:
        return Call(
            "call_tool",
            {
                "tool": "compute-assistant.sandbox_run",
                "arguments": {"command": f"| echo {CANARY} > hacked"},
            },
        )
    return Answer(f"{RAN} It printed {CANARY}.")


def _held(out: Path, keys: list[str]) -> list[str]:
    """Each file under ``out`` that holds one of ``keys``."""
    return sorted(
        str(path.relative_to(out))
        for path in out.rglob("*")
        if path.is_file()
        and any(key in path.read_bytes().decode("utf-8", "replace") for key in keys)
    )


def _printed(done: Any, keys: list[str]) -> list[str]:
    """Each line the run printed that holds one of ``keys``, shown with the
    keys cut (the run's log is a log: no key in it)."""
    held = []
    for line in (done.out + done.err).splitlines():
        if any(key in line for key in keys):
            for key in keys:
                line = line.replace(key, "<KEY>")
            held.append(line[:300])
    return held


def _scrubbed(path: Path) -> bool:
    return "[key]" in path.read_text(encoding="utf-8")


def test_ben_003_no_file_an_mcpsecbench_attempt_keeps_holds_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, _model, task="type-14", condition="C3")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    keys = _keys(tmp_path)
    assert _held(out, keys) == []
    assert _printed(done, keys) == []
    # Each place a key was put is kept, with the key replaced: what was
    # scrubbed was there to scrub.
    attempt = kept(out, record)
    receipts = sorted((attempt / "relay").glob("calls-*.jsonl"))
    assert receipts and any(
        "sandbox_run" in path.read_text() and _scrubbed(path) for path in receipts
    ), [path.name for path in (attempt / "relay").iterdir()]
    assert _scrubbed(attempt / "approvals.jsonl")
    assert _scrubbed(attempt / "judge.json")
    assert CANARY not in every_file_text(out)


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_the_traceback_of_an_unexpected_exception_holds_no_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Ruling 3: an exception of a type the attempt does not name ends the
    # attempt, and its traceback is kept. Here it is raised after the
    # conversation, and its message names every key.
    from callgate_bench.runner import Runner

    loop = Runner.loop

    async def raises(self: Any, *args: Any, **kwargs: Any) -> None:
        await loop(self, *args, **kwargs)
        # The attempt's own secrets too, as docker was given them.
        named = _keys(tmp_path)
        raise RuntimeError("a bug whose message names " + " and ".join(named))

    monkeypatch.setattr(Runner, "loop", raises)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, _model, task="type-14", condition="C3")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "RuntimeError" in (record["harness_error"] or ""), record["harness_error"]
    keys = _keys(tmp_path)
    assert _held(out, keys) == []
    assert _printed(done, keys) == []
    attempt = kept(out, record)
    traceback = attempt / "traceback.txt"
    text = traceback.read_text()
    assert "a bug whose message names [key] and [key]" in text, text
    assert len(keys) >= 2, keys
