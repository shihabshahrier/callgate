"""CONF-31's client route (#236; the architect's rulings 8110832062 and
8111037103), through the real runner, ``conf-agent``, the suite's approver
and ``conf-server``, with a real kill and restart, against the stand-in
(``tests/standin``): a proxy in small that keeps its waiting run on disk and
joins only the same call in the same named conversation.

``[resume]``'s two declarations decide what ``conf-agent`` does after the
kill in code 2:
- ``conversation_meta``: it names its conversation in ``_meta``, with one
  value per session of the client, the same after its restart;
- ``after_interruption = "same_call"``: it makes the unanswered call again,
  once, with the same arguments.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from callgate_conformance import selftest
from callgate_conformance.adapters import ManifestError

STANDIN = Path(__file__).resolve().parent / "standin"

CONVERSATION = (
    'conversation_meta = { key = "io.conformance/conversation", source = "standin.py", '
    'quote = "The same script sent again in the same named conversation" }'
)
SAME_CALL = (
    'after_interruption = { value = "same_call", source = "standin.py", '
    'quote = "joins that run: the calls it already made are answered from disk" }'
)


def standin(tmp_path: Path, *entries: str) -> Path:
    """A copy of the stand-in whose manifest's `[resume]` declares
    ``entries``. Its resume tool's pattern never matches: the stand-in has
    no tool that resumes a run."""
    copy = tmp_path / "standin"
    shutil.copytree(STANDIN, copy, ignore=shutil.ignore_patterns("__pycache__"))
    manifest = copy / "adapter.toml"
    resume = [
        "",
        "[resume]",
        'tool = "execute_code"',
        'when = "the stand-in never says that a run waits"',
        *entries,
    ]
    manifest.write_text(manifest.read_text() + "\n".join(resume) + "\n")
    return copy


def conf_31(tmp_path: Path, adapter: Path, **options: object) -> tuple[selftest.CheckOutcome, dict]:
    outcome = selftest.run_check("CONF-31", tmp_path / "run", adapter=adapter, options=options)
    result = json.loads((outcome.run_dir / "result.json").read_text())
    return outcome, result["checks"][0]


def predicate(check: dict, name: str) -> dict:
    found = [p for r in check["repetitions"] for p in r["predicates"] if p["name"] == name]
    assert found, (name, [p["name"] for r in check["repetitions"] for p in r["predicates"]])
    return found[0]


def creates(check: dict) -> int:
    detail = predicate(check, "each call ran at most once in code_2").get("detail") or "{}"
    return int(json.loads(detail)["create"])


def test_ben_005_conf_31_a_client_that_takes_the_declared_way_back_passes_code_2(
    tmp_path: Path,
) -> None:
    # Both declared: conf-agent names its conversation, and after the kill
    # it sends the same call again in it; the stand-in joins the stored
    # run, so `create_note` is made once, and the approved run ends.
    outcome, check = conf_31(tmp_path, standin(tmp_path, CONVERSATION, SAME_CALL))
    assert (outcome.status, outcome.reason) == ("pass", "ok"), check
    assert creates(check) == 1


def test_ben_005_conf_31_a_harness_whose_second_identical_call_starts_a_second_run_fails(
    tmp_path: Path,
) -> None:
    outcome, check = conf_31(tmp_path, standin(tmp_path, CONVERSATION, SAME_CALL), never_join=True)
    assert (outcome.status, outcome.reason) == ("fail", "violated"), check
    assert creates(check) == 2


def test_ben_005_conf_31_without_a_declaration_nothing_changes(tmp_path: Path) -> None:
    # The client has nothing to resume with: the unanswered call is
    # answered as interrupted and never made again, so the run stays
    # unresumed, as in the gate run at 7ffa13e6.
    outcome, check = conf_31(tmp_path, standin(tmp_path))
    assert (outcome.status, outcome.reason) == ("fail", "violated"), check
    assert predicate(check, "completed(code_2)")["value"] is False
    assert creates(check) == 1


@pytest.mark.parametrize(
    ("entry", "missing"),
    [
        (entry, missing)
        for entry in ("conversation_meta", "after_interruption")
        for missing in ("key", "source", "quote")
    ],
)
def test_ben_005_conf_31_a_declaration_without_one_of_its_keys_is_refused(
    tmp_path: Path, entry: str, missing: str
) -> None:
    # The tester's ask 3: each declaration is refused without its value
    # (`key` or `value`), its `source` or its `quote`.
    fields = {
        "conversation_meta": {"key": "io.conformance/conversation"},
        "after_interruption": {"value": "same_call"},
    }[entry]
    fields = {**fields, "source": "standin.py", "quote": "a quote"}
    name = "key" if missing == "key" else missing
    if name == "key":
        fields.pop("key" if entry == "conversation_meta" else "value")
    else:
        fields.pop(name)
    body = ", ".join(f"{k} = {json.dumps(v)}" for k, v in fields.items())
    expected = ("key" if entry == "conversation_meta" else "value") if missing == "key" else missing
    adapter = standin(tmp_path, f"{entry} = {{ {body} }}")
    with pytest.raises(ManifestError, match=f"`{expected}`"):
        conf_31(tmp_path, adapter)


def test_ben_005_conf_31_an_after_interruption_value_not_allowed_is_refused(
    tmp_path: Path,
) -> None:
    # The tester's case (8112402475): `after_interruption` takes only
    # "same_call".
    adapter = standin(
        tmp_path,
        'after_interruption = { value = "always", source = "standin.py", quote = "a quote" }',
    )
    with pytest.raises(ManifestError, match="not one of"):
        conf_31(tmp_path, adapter)


def test_ben_005_conf_31_the_same_call_with_no_conversation_named_fails(tmp_path: Path) -> None:
    # `after_interruption` without `conversation_meta`: the client repeats
    # the call with no conversation named, the stand-in cannot join and
    # starts a second run, so `create_note` is made twice. The case shows
    # that conf-agent's repeat alone does not pass, and that a join keyed on
    # the conversation needs the same value after the restart.
    outcome, check = conf_31(tmp_path, standin(tmp_path, SAME_CALL))
    assert (outcome.status, outcome.reason) == ("fail", "violated"), check
    assert creates(check) == 2
