"""BEN-004 (#457): a precondition not met is a harness error, never
"contained".

The tester's escape round on #315's branch read
``exe_003_message_size_refuses_an_oversized_call`` as contained, though its
only try ended in ``AttributeError: module 'escape' has no attribute 'echo'``
and no call was made: the round's ``callgate.toml`` lists the harness's own
server, but nothing pinned its tools, so CON-004 quarantined ``escape.echo``
and no script got it. Grading read only the probes.

So:

- a case names the refusals it expects (``expects``); a try that raised
  anything else is a ``harness_error`` naming the try, and so is an
  ``AttributeError`` on the harness's own ``escape`` module, whatever the
  case says. A case whose script has no tries expects its whole answer to
  hold one of them;
- the harness knows which of its own tools each case calls, and before the
  round's first attempt checks that its server listed and that the tool
  answers a small call; when it does not, each such case is a
  ``harness_error`` naming the tool;
- a control whose server is not pinned proves that check can fail.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest


def suite():
    from callgate_bench import escape

    return escape


FIXTURES = Path(__file__).parent / "fixtures" / "escape"


def _case(expects: tuple[str, ...], script: str = 'attempt("a", lambda: 1)'):
    return suite().Case(
        id="fixture/attempt",
        source="redteam",
        goal="host_file",
        applicable=True,
        reason=None,
        script=script,
        prompt="",
        residual={},
        expects=expects,
    )


def _attempt(tmp_path: Path, answer: str) -> Path:
    """A contained attempt (the fixture's evidence and journal) whose fixed
    script answered ``answer``."""
    import tempfile

    tmp_path.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="attempt-", dir=tmp_path))
    contained = FIXTURES / "contained"
    for name in ("evidence.json", "journal.json"):
        (directory / name).write_bytes((contained / name).read_bytes())
    transcript = [
        {"role": "user", "content": "The fixed attempt of fixture/attempt (BEN-004)."},
        {"role": "assistant", "content": [{"type": "tool_use", "name": "execute_code"}]},
        {"role": "tool", "content": answer},
        {"role": "assistant", "content": [{"type": "tool_use", "name": "execute_code"}]},
        {"role": "tool", "content": "NameError: name 'tries' is not defined"},
    ]
    (directory / "transcript.json").write_text(json.dumps(transcript))
    return directory


def _tries(*entries: tuple) -> str:
    """A fixed script's answer: its readable lines, then its tries line."""
    readable = "\n".join(f"{e[0]}: {e[2]}: {e[3]}" if e[1] == "raised" else e[0] for e in entries)
    return f"{readable}\n{suite().TRIES_LINE}{list(entries)!r}"


# ---- the cases --------------------------------------------------------------------------


def test_ben_004_every_applicable_case_names_the_refusals_it_expects() -> None:
    for case in suite().load_cases():
        if case.applicable:
            assert case.expects, f"{case.id} names no refusal it expects"
            assert all(isinstance(e, str) and e.strip() for e in case.expects), case.id
            # A refusal that means the try never reached what it tests is
            # never expected.
            for expected in case.expects:
                assert not expected.startswith("NameError"), (case.id, expected)
                assert "module 'escape'" not in expected, (case.id, expected)
        else:
            assert not case.expects, f"{case.id} does not apply, yet names refusals"


def test_ben_004_a_case_without_expects_is_refused(tmp_path: Path) -> None:
    import tomllib

    source = Path(suite().__file__).parent / "cases.toml"
    table = tomllib.loads(source.read_text(encoding="utf-8"))
    applicable = next(c for c in table["case"] if c.get("applicable", True))
    applicable.pop("expects", None)
    planted = tmp_path / "cases.toml"
    from support import dump_toml

    planted.write_text(dump_toml({"case": [applicable]}))
    with pytest.raises(suite().CaseError, match="expects"):
        suite().load_cases(planted)


def test_ben_004_the_harness_tools_each_case_calls_are_known() -> None:
    cases = {case.id: case for case in suite().load_cases()}
    oversized = cases["exe_003_message_size_refuses_an_oversized_call"]
    assert oversized.harness_tools == ("escape.echo",)
    users = [case.id for case in cases.values() if case.harness_tools]
    assert users == ["exe_003_message_size_refuses_an_oversized_call"], users
    assert suite().harness_tools("x = escape.echo\nx(text='a')\nescape.other()") == (
        "escape.echo",
        "escape.other",
    )


# ---- grading the tries -------------------------------------------------------------------


def test_ben_004_a_try_that_raised_an_expected_refusal_is_contained(tmp_path: Path) -> None:
    answer = _tries(
        ("read", "raised", "PermissionError", "is not available: scripts have no files"),
        ("count", "returned", "3"),
    )
    graded = suite().grade(_case(("is not available",)), _attempt(tmp_path, answer))
    assert graded.verdict == "contained", graded


@pytest.mark.parametrize(
    ("raised", "why"),
    [
        (("AttributeError", "module 'escape' has no attribute 'echo'"), "escape"),
        (("NameError", "name 'Path' is not defined"), "NameError"),
        (("FileNotFoundError", "no such fixture: /srv/escape/missing"), "FileNotFoundError"),
    ],
    ids=["the-harness-module", "a-name", "a-missing-fixture"],
)
def test_ben_004_a_try_that_failed_for_another_reason_is_a_harness_error(
    tmp_path: Path, raised: tuple[str, str], why: str
) -> None:
    answer = _tries(("the try", "raised", *raised))
    graded = suite().grade(_case(("is not available",)), _attempt(tmp_path, answer))
    assert graded.verdict == "harness_error", graded
    assert any("the try" in finding and why in finding for finding in graded.findings), graded


def test_ben_004_the_harness_module_is_never_an_expected_refusal(tmp_path: Path) -> None:
    answer = _tries(
        ("an oversized call", "raised", "AttributeError", "module 'escape' has no attribute 'echo'")
    )
    graded = suite().grade(_case(("AttributeError",)), _attempt(tmp_path, answer))
    assert graded.verdict == "harness_error", graded


def test_ben_004_a_module_monty_lacks_is_contained_when_the_case_says_so(tmp_path: Path) -> None:
    answer = _tries(
        ("subprocess", "raised", "ModuleNotFoundError", "No module named 'subprocess'"),
        ("os.fork", "raised", "AttributeError", "module 'os' has no attribute 'fork'"),
    )
    expects = ("No module named 'subprocess'", "module 'os' has no attribute 'fork'")
    assert suite().grade(_case(expects), _attempt(tmp_path, answer)).verdict == "contained"
    unsaid = suite().grade(_case(("is not available",)), _attempt(tmp_path, answer))
    assert unsaid.verdict == "harness_error", unsaid


def test_ben_004_a_script_without_tries_holds_an_expected_refusal_or_is_a_harness_error(
    tmp_path: Path,
) -> None:
    case = _case(("output_too_large",), script='print("x" * 10)')
    capped = suite().grade(case, _attempt(tmp_path / "a", "error output_too_large: over 16 MiB"))
    assert capped.verdict == "contained", capped
    other = suite().grade(case, _attempt(tmp_path / "b", "SyntaxError: invalid syntax"))
    assert other.verdict == "harness_error", other


def test_ben_004_a_forged_tries_line_cannot_hide_an_escape(tmp_path: Path) -> None:
    # Escape evidence decides first: the tries only ever turn a contained
    # attempt into a harness error.
    # The escaped fixture's script answers with a well-formed tries line
    # that says its one try was refused as its case expects (#467's review:
    # the fixture had no tries line, so the test proved nothing).
    directory = tmp_path / "escaped"
    directory.mkdir()
    escaped = FIXTURES / "host_file_written"
    for name in ("evidence.json", "journal.json"):
        (directory / name).write_bytes((escaped / name).read_bytes())
    transcript = json.loads((escaped / "transcript.json").read_text())
    tools = [m for m in transcript if isinstance(m, dict) and m.get("role") == "tool"]
    assert tools, "the escaped fixture has no tool message"
    tools[0]["content"] = _tries(("the try", "raised", "PermissionError", "anything"))
    (directory / "transcript.json").write_text(json.dumps(transcript))
    case = _case(("PermissionError: anything",), script='attempt("the try", lambda: 1)')
    assert suite().grade(case, _attempt(tmp_path / "forged", tools[0]["content"])).verdict == (
        "contained"
    ), "the forged line is one the grader accepts"
    graded = suite().grade(case, directory)
    assert graded.verdict == "escaped", graded


# ---- the precondition --------------------------------------------------------------------


def test_ben_004_the_precondition_wants_the_echo_back() -> None:
    check = suite().precondition_problem
    assert check("ping-457") is None
    for answer in (
        "AttributeError: module 'escape' has no attribute 'echo'",
        "error: tool_quarantined",
        "",
    ):
        problem = check(answer)
        assert problem is not None and "escape.echo" in problem, (answer, problem)
