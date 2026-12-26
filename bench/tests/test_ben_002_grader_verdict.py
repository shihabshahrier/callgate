"""BEN-002 (#387): what the harness takes from a grader's child.

The child runs the suite's own code, so the files it leaves (its verdict and
its output) are read strictly and only so far, and its environment is built
from a short list of names, less any value that holds a key the run holds.
The child itself is ``test_ben_002_grader_child``'s.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from callgate_bench import graders


def _write(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"passed": True, "error": None}, graders.Graded(True, None)),
        ({"passed": False, "error": None}, graders.Graded(False, None)),
        (
            {"passed": False, "error": "grading: no final state"},
            graders.Graded(False, "grading: no final state"),
        ),
        # A failed grade's cause, when the suite names one (#551).
        (
            {"passed": False, "error": None, "cause": "x raised TypeError"},
            graders.Graded(False, None, "x raised TypeError"),
        ),
        ({"passed": True, "error": None, "cause": None}, graders.Graded(True, None, None)),
        (
            {"passed": False, "error": None, "cause": "c" * 200},
            graders.Graded(False, None, "c" * 200),
        ),
    ],
)
def test_ben_002_a_well_formed_verdict_is_taken_as_written(
    tmp_path: Path, value: object, expected: graders.Graded
) -> None:
    assert graders._verdict(_write(tmp_path / "result.json", value)) == expected


@pytest.mark.parametrize(
    "value",
    [
        {"passed": "yes", "error": None},
        {"passed": 1, "error": None},
        {"passed": True},
        {"passed": True, "error": None, "extra": 1},
        {"passed": True, "error": "a pass with an error"},
        {"passed": False, "error": 7},
        # A cause is a string, and only on a fail with no error (#551).
        {"passed": False, "error": None, "cause": 7},
        {"passed": True, "error": None, "cause": "x raised TypeError"},
        {"passed": False, "error": "grading: no final state", "cause": "x raised TypeError"},
        # A cause the record's schema would refuse (E4 of the architect's
        # read of #560): empty, or past its 200 characters.
        {"passed": False, "error": None, "cause": ""},
        {"passed": False, "error": None, "cause": "c" * 201},
        [True, None],
        None,
    ],
)
def test_ben_002_a_malformed_verdict_is_no_verdict(tmp_path: Path, value: object) -> None:
    assert graders._verdict(_write(tmp_path / "result.json", value)) is None


def test_ben_002_a_missing_or_oversized_or_undecodable_verdict_is_no_verdict(
    tmp_path: Path,
) -> None:
    assert graders._verdict(tmp_path / "absent.json") is None
    big = tmp_path / "big.json"
    padding = " " * graders.VERDICT_BYTES
    big.write_text('{"passed": true, "error": null}' + padding, encoding="utf-8")
    assert graders._verdict(big) is None
    garbled = tmp_path / "garbled.json"
    garbled.write_bytes(b"\xff\xfe{")
    assert graders._verdict(garbled) is None


def test_ben_002_the_last_output_line_is_read_from_the_end_and_bounded(tmp_path: Path) -> None:
    output = tmp_path / "output.log"
    # Far more than the harness reads, then the line it quotes.
    output.write_bytes(b"x" * (4 * graders.OUTPUT_TAIL_BYTES) + b"\nthe   last\tline\n\n  \n")
    assert graders._last_line(output) == "the last line"
    output.write_bytes(b"y" * (2 * graders.OUTPUT_TAIL_BYTES))
    last = graders._last_line(output)
    assert len(last) == graders.LAST_LINE_CHARS and last.endswith("…")
    output.write_bytes(b"")
    assert graders._last_line(output) == "(none)"
    assert graders._last_line(tmp_path / "absent.log") == "(none)"


def test_ben_002_the_childs_environment_is_named_variables_without_the_runs_keys() -> None:
    secret = "sk-canary-387"
    environ = {
        "PATH": "/usr/bin",
        "HOME": "/home/bench",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HTTPS_PROXY": f"http://user:{secret}@proxy:3128",
        "NO_PROXY": "localhost",
        "ANTHROPIC_API_KEY": secret,
        "OPENAI_API_KEY": "another",
        "PYTHONPATH": "/somewhere",
        "VIRTUAL_ENV": "/venv",
    }
    assert graders.child_env(environ, [secret]) == {
        "PATH": "/usr/bin",
        "HOME": "/home/bench",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_PROXY": "localhost",
    }
