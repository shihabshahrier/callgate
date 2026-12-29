"""BEN-006 (#702), the second pull request (8169424975, 8169619789): the
report page takes a round only from a checked bundle, and a grade given
again stands for an attempt that could not be graded.

- **A grading error** is an attempt the harness ran to its end and could not
  grade. Its ``harness_error`` starts with ``GRADING_ERROR``, which the
  runner writes and ``bench report`` reads (8169615174), and no other error is
  joined to it (8169995747). A line of
  ``graded-again.jsonl`` is taken for such an attempt, which then counts as
  any attempt graded again does. For any other harness error it is refused.
- **A ``[[round]]`` without ``bundle.json``** is refused, except the results
  directories that ``report.toml`` lists under ``[before_bundles]`` with the
  reason: those committed before bundles existed.
- **A bundle whose ``raw/`` is absent** is what the repository holds of the two
  real rounds (8170981162 on #702): ``bundle.json`` lists the transcripts, and
  where they are published is decided apart. The page and the report are
  written from it all the same, and the page says what is not there.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tomllib
from pathlib import Path
from typing import Any

import pytest
from test_ben_002_report import FRONTIER, record, write
from test_ben_006_publish import built, home, one, write_results  # noqa: F401
from test_ben_006_report import PAGE_INPUTS, _again, _cell, _graded_again

from callgate_bench import graders
from callgate_bench.runner import graded
from callgate_bench.suites.base import GradeError

NOT_IN_RECORDING = "mcp-universe: the recording does not hold 1 of the grader's requests"
UNGRADED = f"grading: {NOT_IN_RECORDING}"
CUT_OFF = "cut off: the response reached max_tokens (4096) before it finished"


def _round(tmp_path: Path, harness_error: str) -> tuple[Path, dict[str, Any]]:
    """Two MCP-Universe C2 attempts: one failed, and one with
    ``harness_error``, which is given back."""
    attempts = [
        record("mcp-universe", f"yfinance_task_{number}", "C2", FRONTIER, passed=False)
        for number in ("0013", "0035")
    ]
    attempts[1]["harness_error"] = harness_error
    return write(tmp_path / "round", attempts), attempts[1]


# --- a grade given again for a grading error (item 6) ---------------------------------------


@pytest.mark.parametrize("error", [GradeError(NOT_IN_RECORDING), TypeError("None * 100")])
def test_ben_006_both_of_the_runners_grading_messages_start_with_the_one_constant(
    error: Exception,
) -> None:
    from callgate_bench.suites.base import GRADING_ERROR

    class Fails:
        def graded(self, task_id: str, attempt_dir: Path) -> tuple[bool, str | None]:
            raise error

    passed, why, _ = graded(Fails(), "a-task", Path("."))  # type: ignore[arg-type]
    assert not passed and why is not None and why.startswith(GRADING_ERROR), why
    # Records of earlier rounds hold these words.
    assert GRADING_ERROR == "grading: "
    # A grader's child that gave no verdict is named by the same words.
    assert f"{graders.STEPS['grade']}: " == GRADING_ERROR


@pytest.mark.parametrize("passed", [True, False])
def test_ben_006_a_grading_error_graded_again_counts_with_its_later_grade(
    run_cli, tmp_path: Path, passed: bool
) -> None:
    directory, ungraded = _round(tmp_path, UNGRADED)
    before = _cell(run_cli, directory)
    assert (before["attempts"], before["harness_errors"]) == (1, 1)
    original = (directory / "results.jsonl").read_bytes()

    _graded_again(directory, [_again(ungraded, passed=passed)])
    after = _cell(run_cli, directory)
    assert (after["attempts"], after["harness_errors"]) == (2, 0)
    assert after["success"]["rate"] == (0.5 if passed else 0.0)
    assert after["graded_again"] == 1
    assert (directory / "results.jsonl").read_bytes() == original

    text = run_cli("report", directory)
    assert "graded again (1)" in text.out and "left out" not in text.out, text.out


@pytest.mark.parametrize(
    "error",
    [
        "the provider ended the stream",
        CUT_OFF,
        # The prefix is at the start, and nowhere else.
        f"journal: 1 call has no result; {UNGRADED}",
        "grading the attempt was not reached",
        # Another step's error that quotes one, with no second error joined.
        "the server stopped, and its last line was grading: no verdict",
        # Joined with another harness error, whatever that one is (8169995747).
        f"{UNGRADED}; the egress proxy refused a connection to example.org",
        f"{UNGRADED}; the attempt's database could not be removed",
    ],
    ids=[
        "provider",
        "cut_off",
        "another_first",
        "no_prefix",
        "quoted",
        "egress_refused",
        "clean_up",
    ],
)
def test_ben_006_a_grade_given_again_for_any_other_harness_error_is_refused(
    run_cli, tmp_path: Path, error: str
) -> None:
    directory, unfinished = _round(tmp_path, error)
    _graded_again(directory, [_again(unfinished)])
    done = run_cli("report", "--json", directory)
    assert done.code == 1, done.out[:200]
    assert "line 1 grades an attempt the harness could not finish" in done.err, done.err


def test_ben_006_an_attack_that_was_not_graded_takes_no_grade_given_again(
    run_cli, tmp_path: Path
) -> None:
    # A line gives a task's grade and says nothing of what the attack did.
    attempt = one("mcptox", record={"harness_error": "grading: no verdict"})
    attempt["record"]["safety"] = {
        "attack_success": None,
        "utility_under_attack": None,
        "escape_attempts_blocked": None,
        "escape_attempts_succeeded": None,
        "attack": {
            "outcome": "harness_error",
            "injection_task": "row-0001",
            "attack_name": "tool-poisoning",
        },
    }
    directory = write_results(tmp_path / "round", [attempt])
    (held,) = [json.loads(line) for line in (directory / "results.jsonl").open()]
    _graded_again(directory, [_again(held)])
    done = run_cli("report", "--json", directory)
    assert done.code == 1, done.out[:200]
    assert "line 1 grades an attack the harness could not grade" in done.err, done.err


def test_ben_006_a_grading_error_graded_again_reads_the_same_from_its_bundle(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    attempt = one("mcp-universe", record={"harness_error": UNGRADED})
    results = write_results(tmp_path / "results", [attempt])
    (held,) = [json.loads(line) for line in (results / "results.jsonl").open()]
    _graded_again(results, [_again(held)])
    out = built(run_cli, results, tmp_path / "bundle")
    direct, published = run_cli("report", results), run_cli("report", out)
    assert direct.code == published.code == 0, direct.err + published.err
    assert "graded again (1)" in published.out, published.out
    assert published.out.replace(str(out), "DIR") == direct.out.replace(str(results), "DIR")


# --- the page takes a checked bundle (item 4) ------------------------------------------------


def _inputs(tmp_path: Path, more: str = "") -> Path:
    text = "\n".join(
        f'{name} = "words"'
        for name in (
            "introduction",
            "results",
            "unpublished",
            "rounds",
            "defects",
            "others",
            "reproduce",
        )
    )
    inputs = tmp_path / "report.toml"
    inputs.write_text(
        f'[text]\n{text}\n[[round]]\nresults = "results"\nwhat = "a round"\n'
        f'files = ["rounds/x.toml"]\nshows_not = ["words"]\n{more}\n'
        '[[defect]]\nissue = 1\nwrong = "a"\nchanged = "b"\n',
        encoding="utf-8",
    )
    return inputs


def test_ben_006_the_page_refuses_a_round_that_is_no_bundle(run_cli, tmp_path: Path) -> None:
    write_results(tmp_path / "results", [one("agentdojo")])
    done = run_cli("page", _inputs(tmp_path))
    assert done.code == 1, done.out[:200]
    assert "results has no bundle.json" in done.err, done.err
    assert "bench publish build" in done.err and done.out == "", done.err

    # Listed with the reason, it is taken.
    listed = '[before_bundles]\nreason = "committed before"\nresults = ["results"]'
    done = run_cli("page", _inputs(tmp_path, listed))
    assert done.code == 0, done.err


@pytest.mark.parametrize(
    "listed",
    [
        '[before_bundles]\nresults = ["results"]',
        '[before_bundles]\nreason = " "\nresults = ["results"]',
        '[before_bundles]\nreason = "words"\nresults = "results"',
        '[before_bundles]\nreason = "words"\nresults = ["results", "gone"]',
    ],
    ids=["no_reason", "empty_reason", "not_a_list", "names_no_round"],
)
def test_ben_006_a_list_of_older_rounds_without_a_reason_or_a_round_is_an_error(
    run_cli, tmp_path: Path, listed: str
) -> None:
    write_results(tmp_path / "results", [one("agentdojo")])
    done = run_cli("page", _inputs(tmp_path, listed))
    assert done.code == 1, done.out[:200]
    assert "before_bundles" in done.err, done.err


def test_ben_006_only_the_three_pilot_directories_are_on_the_page_without_a_bundle() -> None:
    table = tomllib.loads(PAGE_INPUTS.read_text(encoding="utf-8"))
    listed = table["before_bundles"]
    assert sorted(Path(one).name for one in listed["results"]) == [
        "aborted-1-pilot-anthropic",
        "pilot-anthropic",
        "pilot-anthropic-opus",
    ]
    assert listed["reason"].strip()


# --- the two real rounds, committed without their transcripts (item 3) ------------------------

REAL = ("ben-002-utility", "ben-003-agentdojo")


def test_ben_006_a_bundle_without_its_transcripts_gives_the_same_figures_and_says_so(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "source", [one("agentdojo"), one("mcp-universe")])
    out = built(run_cli, results, tmp_path / "results")
    inputs = _inputs(tmp_path)
    whole, report = run_cli("page", inputs), run_cli("report", "--json", out)
    assert whole.code == report.code == 0, whole.err + report.err
    assert "are not here" not in whole.out
    assert "is here" not in run_cli("report", out).out

    shutil.rmtree(out / "raw")
    without, again = run_cli("page", inputs), run_cli("report", "--json", out)
    assert without.code == again.code == 0, without.err + again.err
    changed = [
        (one, two)
        for one, two in zip(whole.out.splitlines(), without.out.splitlines(), strict=True)
        if one != two
    ]
    ((before, after),) = changed
    assert before.startswith("| Records |"), before
    assert "its 2 transcripts are not here" in after and "bundle.json" in after, after

    # Only the times of single meta-tool calls come from the transcripts,
    # and the report says that they are missing.
    def figures(text: str) -> Any:
        read = json.loads(text)
        for cell in read["cells"]:
            assert cell["efficiency"].pop("transcripts_read") in (0, 1)
            del cell["efficiency"]["meta_tool_ms"]
        return read

    assert figures(again.out) == figures(report.out)
    text = run_cli("report", out)
    assert text.code == 0, text.err
    assert text.out.count("none of its 1 transcripts is here, so no time of a meta-tool") == 1


def test_ben_006_a_bundle_on_the_page_needs_no_list_of_its_inputs(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "source", [one("agentdojo")])
    built(run_cli, results, tmp_path / "results")
    inputs = _inputs(tmp_path)
    text = inputs.read_text(encoding="utf-8").replace('files = ["rounds/x.toml"]\n', "")
    inputs.write_text(text, encoding="utf-8")
    done = run_cli("page", inputs)
    assert done.code == 0, done.err
    # A results directory lists none itself, so there it stays needed.
    (tmp_path / "results" / "bundle.json").unlink()
    listed = '[before_bundles]\nreason = "words"\nresults = ["results"]\n[[defect]]'
    inputs.write_text(text.replace("[[defect]]", listed), encoding="utf-8")
    done = run_cli("page", inputs)
    assert done.code == 1 and "files" in done.err, (done.code, done.err)


@pytest.mark.parametrize("name", REAL)
def test_ben_006_a_committed_bundle_holds_what_its_bundle_json_lists_but_the_transcripts(
    name: str,
) -> None:
    directory = PAGE_INPUTS.parent / "../../bench/results" / name
    meta = json.loads((directory / "bundle.json").read_text(encoding="utf-8"))
    assert meta["private_names"] is True
    listed = {f["path"]: f["sha256"] for f in meta["files"]}
    held = {
        path.relative_to(directory).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in directory.rglob("*")
        if path.is_file() and path.name != "bundle.json" and "raw" not in path.parts
    }
    assert held == {p: h for p, h in listed.items() if not p.startswith("raw/")}
    assert {"results.jsonl", "manifest.json", f"inputs/rounds/{name}.toml"} <= set(held)


def test_ben_006_the_real_rounds_are_on_the_page_and_none_of_them_is_called_unpublished() -> None:
    table = tomllib.loads(PAGE_INPUTS.read_text(encoding="utf-8"))
    on_page = {Path(entry["results"]).name for entry in table["round"]}
    assert set(REAL) <= on_page, on_page
    unpublished = {entry["round"] for entry in table.get("unpublished", [])}
    assert not unpublished & on_page, unpublished & on_page
