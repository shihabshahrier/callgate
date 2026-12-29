"""BEN-006 (#702), criteria 1, 3 and 8: the report page, grades given again
as files, and the tables rebuilt from a published bundle.

What these tests fix is the tester's choice; a ``test-change:`` commit may
move any of it:

- **The page (criterion 1).** ``bench page docs/benchmark/report.toml`` prints
  the page from the results directories (or bundles) that file names. The
  committed ``docs/benchmark/report.md`` is its output, byte for byte. With
  ``--check PAGE`` the command compares instead of printing: exit 0 when
  ``PAGE`` is its output, 1 otherwise, naming the first line that differs.
- **A grade given again (criterion 3)** is a line of ``graded-again.jsonl``
  in the results directory, beside ``results.jsonl``: ``record`` (the
  attempt as the ledger names it, ``<suite>/<task>/<condition>/<provider>/
  <id>/r<n> at <started_at>``), ``harness_commit`` (40 hex digits), ``reason``,
  ``passed`` and ``cause`` (a string or null). ``bench report`` counts the
  new grade, marks the row (``graded_again`` in a JSON cell: how many of its
  attempts the file graded again; ``graded again`` in the text), and never
  writes to ``results.jsonl``. A line that names no record, or lacks a
  field, is an error (exit 1, as the report's other errors), named by
  its line.
- **Reproduction (criterion 8).** ``bench report`` over a bundle that
  ``bench publish build`` wrote gives the tables it gives over the results
  directory, with no key.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from test_ben_002_report import FRONTIER, record, write
from test_ben_006_publish import ledger_id, one, write_results

REPO = Path(__file__).resolve().parents[2]
PAGE = REPO / "docs" / "benchmark" / "report.md"
PAGE_INPUTS = REPO / "docs" / "benchmark" / "report.toml"
COMMIT = "6097763ae1f0c2b3d4e5f60718293a4b5c6d7e8f"


def _records() -> list[dict[str, Any]]:
    """Two MCP-Universe C2 tasks, both failed as recorded."""
    return [
        record("mcp-universe", task, "C2", FRONTIER, passed=False)
        for task in (
            "financial_analysis/yfinance_task_0013",
            "financial_analysis/yfinance_task_0015",
        )
    ]


def _graded_again(directory: Path, rows: list[dict[str, Any]]) -> Path:
    path = directory / "graded-again.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def _again(target: dict[str, Any], **change: Any) -> dict[str, Any]:
    row = {
        "record": ledger_id(target),
        "harness_commit": COMMIT,
        "reason": "#700: the replayed holders response lacked raise_for_status",
        "passed": True,
        "cause": None,
    }
    row.update(change)
    return row


def _cell(run_cli, directory: Path) -> dict[str, Any]:
    done = run_cli("report", "--json", directory)
    assert done.code == 0, done.err
    (cell,) = json.loads(done.out)["cells"]
    return cell


# --- criterion 3 -------------------------------------------------------------------------


def test_ben_006_a_grade_given_again_changes_the_reports_row_and_marks_it(
    run_cli, tmp_path: Path
) -> None:
    directory = write(tmp_path / "round", _records())
    before = _cell(run_cli, directory)
    assert before["success"]["rate"] == 0.0
    assert before.get("graded_again", 0) == 0

    original = (directory / "results.jsonl").read_bytes()
    first = json.loads(original.splitlines()[0])
    _graded_again(directory, [_again(first)])

    after = _cell(run_cli, directory)
    assert after["success"]["rate"] == 0.5
    assert after["graded_again"] == 1
    assert (directory / "results.jsonl").read_bytes() == original

    text = run_cli("report", directory)
    assert text.code == 0, text.err
    assert "graded again" in text.out, text.out


def test_ben_006_a_grade_given_again_that_names_no_record_is_an_error_naming_its_line(
    run_cli, tmp_path: Path
) -> None:
    directory = write(tmp_path / "round", _records())
    first = json.loads((directory / "results.jsonl").read_text().splitlines()[0])
    stranger = dict(first, task_id="financial_analysis/yfinance_task_0099")
    _graded_again(directory, [_again(first), _again(stranger)])
    done = run_cli("report", "--json", directory)
    assert done.code == 1, (done.code, done.out, done.err)
    assert "graded-again.jsonl" in done.err and re.search(r"\bline 2\b", done.err), done.err


def test_ben_006_a_grade_given_again_without_its_commit_or_reason_is_an_error(
    run_cli, tmp_path: Path
) -> None:
    directory = write(tmp_path / "round", _records())
    first = json.loads((directory / "results.jsonl").read_text().splitlines()[0])
    for missing in ("harness_commit", "reason", "passed"):
        row = _again(first)
        del row[missing]
        _graded_again(directory, [row])
        done = run_cli("report", "--json", directory)
        assert done.code == 1, (missing, done.code, done.out, done.err)
        assert "line 1" in done.err, (missing, done.err)
    _graded_again(directory, [_again(first, harness_commit="6097763a")])
    assert run_cli("report", "--json", directory).code == 1


def test_ben_006_a_bundle_carries_the_graded_again_file_as_written(
    run_cli, isolated_env: Path, tmp_path: Path
) -> None:
    config = isolated_env / ".config" / "callgate-bench"
    config.mkdir(parents=True, exist_ok=True)
    (config / "private-names").write_text("zephyr-orchard-7\n", encoding="utf-8")
    results = write_results(tmp_path / "results", [one("mcp-universe")])
    (target,) = [json.loads(line) for line in (results / "results.jsonl").read_text().splitlines()]
    again = _graded_again(results, [_again(target)])
    out = tmp_path / "bundle"
    done = run_cli("publish", "build", results, out)
    assert done.code == 0, done.out + done.err
    assert (out / "graded-again.jsonl").read_bytes() == again.read_bytes()


# --- criterion 8 -------------------------------------------------------------------------


def test_ben_006_the_report_over_a_bundle_is_the_report_over_its_results(
    run_cli, isolated_env: Path, tmp_path: Path
) -> None:
    config = isolated_env / ".config" / "callgate-bench"
    config.mkdir(parents=True, exist_ok=True)
    (config / "private-names").write_text("zephyr-orchard-7\n", encoding="utf-8")
    results = write_results(
        tmp_path / "results",
        [one("mcp-universe"), one("agentdojo"), one("mcpmark", record={"harness_detail": "x"})],
    )
    out = tmp_path / "bundle"
    done = run_cli("publish", "build", results, out)
    assert done.code == 0, done.out + done.err
    for form in ((), ("--json",)):
        direct = run_cli("report", *form, results)
        published = run_cli("report", *form, out)
        assert direct.code == 0 and published.code == 0, (direct.err, published.err)
        # The report names the directory it read, which is the one difference.
        assert published.out.replace(str(out), "DIR") == direct.out.replace(str(results), "DIR")


# --- criterion 1 -------------------------------------------------------------------------


def test_ben_006_the_committed_page_is_what_the_page_command_writes(run_cli) -> None:
    assert PAGE_INPUTS.is_file(), f"{PAGE_INPUTS.relative_to(REPO)} is not committed"
    assert PAGE.is_file(), f"{PAGE.relative_to(REPO)} is not committed"
    done = run_cli("page", PAGE_INPUTS)
    assert done.code == 0, done.err
    assert done.out == PAGE.read_text(encoding="utf-8")


def test_ben_006_the_page_check_fails_on_one_changed_number(run_cli, tmp_path: Path) -> None:
    assert run_cli("page", PAGE_INPUTS, "--check", PAGE).code == 0
    rows = PAGE.read_text(encoding="utf-8").splitlines(keepends=True)
    number = next(i for i, row in enumerate(rows) if row.startswith("|") and re.search(r"\d", row))
    digit = re.search(r"\d", rows[number])
    assert digit is not None
    changed = str((int(digit.group()) + 1) % 10)
    rows[number] = rows[number][: digit.start()] + changed + rows[number][digit.end() :]
    copy = tmp_path / "report.md"
    copy.write_text("".join(rows), encoding="utf-8")
    done = run_cli("page", PAGE_INPUTS, "--check", copy)
    assert done.code == 1, (done.code, done.out, done.err)
    assert re.search(rf"\bline {number + 1}\b", done.out + done.err), done.out + done.err
