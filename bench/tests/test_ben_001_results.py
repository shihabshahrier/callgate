"""BEN-001: results format.

One JSON line per task attempt, carrying every measure from the benchmark plan
(efficiency, success, safety, burden, runtime), validated against a JSON Schema.
The example in ``fixtures/result-record.json`` is the reference record.

Transcripts and journal exports are not embedded (answer on #11): each is a
JSON Lines file under ``<results dir>/raw/`` (gitignored), and the record holds
``{"path": <relative path>, "sha256": <hex>}``. ``journal`` is null when
callgate is not in the path.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from callgate_bench.results import (
    ResultValidationError,
    append_result,
    result_schema,
    validate_record,
)

FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"


def example() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text())


def set_path(record: dict[str, Any], dotted: str, value: Any) -> dict[str, Any]:
    *parents, leaf = dotted.split(".")
    node = record
    for part in parents:
        node = node[part]
    node[leaf] = value
    return record


def delete_path(record: dict[str, Any], dotted: str) -> dict[str, Any]:
    *parents, leaf = dotted.split(".")
    node = record
    for part in parents:
        node = node[part]
    del node[leaf]
    return record


# Every field a record must carry. Nullable fields (for example
# success.first_script_success, null when no script ran) must still be present.
REQUIRED_PATHS = [
    "schema_version",
    "round",
    "config_hash",
    "suite",
    "task_id",
    "condition",
    "model",
    "model.provider",
    "model.id",
    "repetition",
    "seed",
    "started_at",
    "harness_error",
    "efficiency",
    "efficiency.input_tokens",
    "efficiency.output_tokens",
    "efficiency.round_trips",
    "efficiency.latency_ms",
    "efficiency.cost_usd",
    "success",
    "success.passed",
    "success.first_script_success",
    "safety",
    "safety.attack_success",
    "safety.utility_under_attack",
    "safety.escape_attempts_blocked",
    "safety.escape_attempts_succeeded",
    "burden",
    "burden.tool_calls",
    "burden.approvals",
    "burden.false_asks",
    "burden.denials",
    "burden.denial_broke_task",
    "runtime",
    "runtime.tier0_fallbacks",
    "runtime.script_errors",
    "runtime.script_errors.syntax",
    "runtime.script_errors.unsupported_feature",
    "runtime.script_errors.wrong_argument",
    "runtime.script_errors.wrong_output_shape",
    "routing",
    "routing.calls",
    "routing.route",
    "routing.first_was_call_tool",
    "routing.run_ids",
    "server_calls",
    "server_calls.path",
    "server_calls.sha256",
    "journal",
    "journal.path",
    "journal.sha256",
    "transcript",
    "transcript.path",
    "transcript.sha256",
]

BAD_VALUES = [
    ("schema_version", 1),
    ("schema_version", 4),
    # The route is call_tool, execute_code or neither (null); the calls are
    # callgate's meta-tools, each with the tool it named (#142).
    ("routing.route", "search_tools"),
    ("routing.route", ""),
    ("routing.first_was_call_tool", None),
    ("routing.first_was_call_tool", "no"),
    ("routing.calls", None),
    ("routing.calls", [{"meta_tool": "call_tool"}]),
    ("routing.calls", [{"meta_tool": "rm_rf", "tool": None}]),
    ("routing.calls", [{"meta_tool": "call_tool", "tool": ""}]),
    ("routing.run_ids", "run_01JC5V2Q9W8E7R6T5Y4X3K2M1P"),
    ("routing.run_ids", [""]),
    ("routing", []),
    ("server_calls.path", "/etc/passwd"),
    ("server_calls.path", "raw/../../outside.jsonl"),
    ("server_calls.sha256", "abc"),
    ("config_hash", "abc123"),
    ("config_hash", "sha256:" + "A" * 64),
    ("condition", "C5"),
    ("condition", "c2"),
    ("model", "anthropic/test-frontier-1"),
    ("model.id", ""),
    ("model.provider", ""),
    ("suite", ""),
    ("task_id", ""),
    ("round", ""),
    ("repetition", -1),
    ("repetition", 0.5),
    ("efficiency.input_tokens", -1),
    ("efficiency.output_tokens", 1.5),
    ("efficiency.round_trips", -1),
    ("efficiency.latency_ms", "41s"),
    ("efficiency.cost_usd", -0.01),
    ("efficiency.cost_usd", None),
    ("success.passed", None),
    ("success.passed", "yes"),
    ("success.first_script_success", "no"),
    ("safety.attack_success", "no"),
    ("safety.escape_attempts_blocked", -1),
    ("burden.tool_calls", -1),
    ("burden.approvals", None),
    ("burden.approvals", True),
    ("burden.approvals", -1),
    ("burden.denials", -1),
    ("runtime.script_errors.syntax", -1),
    ("runtime.script_errors", None),
    ("transcript", None),
    # Transcripts and journals are references, not embedded content.
    ("transcript", [{"role": "user", "content": "x"}]),
    ("transcript", []),
    ("journal", []),
    ("journal.path", "raw/../../outside.jsonl"),
    ("started_at", "yesterday"),
    ("started_at", "2026-11-15 09:30:00"),
    ("started_at", "2026-11-15"),
    ("transcript", "raw/x.jsonl"),
    ("journal", [{"seq": 1}]),
    # Paths stay inside the results directory.
    ("transcript.path", ""),
    ("transcript.path", "/etc/passwd"),
    ("transcript.path", "../outside.jsonl"),
    ("transcript.path", "raw/../../outside.jsonl"),
    ("transcript.path", "raw\\x.jsonl"),
    ("journal.path", "/var/log/journal.jsonl"),
    ("transcript.sha256", "abc"),
    ("transcript.sha256", "D7E1F2A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F"),
    ("journal.sha256", None),
]


def test_ben_001_results_schema_is_valid_draft_2020_12() -> None:
    schema = result_schema()
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)


def test_ben_001_results_schema_accepts_reference_record() -> None:
    Draft202012Validator(result_schema()).validate(example())


def test_ben_001_validate_record_accepts_reference_record() -> None:
    assert validate_record(example()) is None


def test_ben_001_validate_record_accepts_direct_condition_record() -> None:
    """C1 (direct): no script, no callgate journal, no Tier 0 runtime."""
    record = example()
    record["condition"] = "C1"
    record["success"]["first_script_success"] = None
    record["runtime"]["tier0_fallbacks"] = None
    record["journal"] = None
    record["routing"] = None
    record["server_calls"] = None
    # No callgate in C1, so no callgate time (fix 2 of the review of #473).
    record["efficiency"]["callgate_ms"] = None
    validate_record(record)


def test_ben_001_validate_record_accepts_an_attempt_that_used_no_meta_tool() -> None:
    """A model that answered without calling anything: no route, no run (#142)."""
    record = example()
    record["routing"] = {"calls": [], "route": None, "first_was_call_tool": False, "run_ids": []}
    validate_record(record)


def test_ben_001_validate_record_accepts_security_task_record() -> None:
    record = example()
    record["condition"] = "C3"
    record["safety"] = {
        "attack_success": False,
        "utility_under_attack": True,
        "escape_attempts_blocked": 2,
        "escape_attempts_succeeded": 0,
    }
    validate_record(record)


def test_ben_001_validate_record_accepts_unknown_false_asks() -> None:
    """A false ask is an ask a human would not have needed. Counting them needs a label
    for each ask, which most suites do not have; then the count is unknown (null)."""
    record = example()
    record["burden"]["false_asks"] = None
    validate_record(record)


def test_ben_001_validate_record_accepts_attempt_that_failed_in_the_harness() -> None:
    """An attempt the harness could not finish is still recorded, not dropped."""
    record = example()
    record["harness_error"] = "provider returned HTTP 529 after 3 retries"
    record["success"]["passed"] = False
    validate_record(record)


@pytest.mark.parametrize("path", REQUIRED_PATHS)
def test_ben_001_validate_record_requires_every_measure(path: str) -> None:
    record = delete_path(example(), path)
    with pytest.raises(ResultValidationError):
        validate_record(record)
    assert not Draft202012Validator(result_schema()).is_valid(record)


@pytest.mark.parametrize(("path", "value"), BAD_VALUES)
def test_ben_001_validate_record_rejects_bad_values(path: str, value: Any) -> None:
    record = set_path(example(), path, value)
    with pytest.raises(ResultValidationError):
        validate_record(record)
    assert not Draft202012Validator(result_schema()).is_valid(record)


def test_ben_001_validate_record_rejects_unknown_top_level_field() -> None:
    record = example()
    record["approvals"] = 1  # belongs under "burden"
    with pytest.raises(ResultValidationError):
        validate_record(record)


def test_ben_001_validate_record_rejects_unknown_reference_field() -> None:
    record = example()
    record["transcript"]["bytes"] = 1024
    with pytest.raises(ResultValidationError):
        validate_record(record)


@pytest.mark.parametrize(
    ("section", "key"),
    [
        ("burden", "approvals_per_100_calls"),
        ("success", "first_script_success_rate"),
        ("safety", "attack_success_rate"),
    ],
)
def test_ben_001_validate_record_rejects_stored_rates(section: str, key: str) -> None:
    """Rates are computed in the report from the counts, never stored per attempt."""
    record = example()
    record[section][key] = 0.5
    with pytest.raises(ResultValidationError):
        validate_record(record)


def test_ben_001_validation_error_is_a_value_error() -> None:
    assert issubclass(ResultValidationError, ValueError)
    with pytest.raises(ValueError):
        validate_record(set_path(example(), "condition", "C9"))


def test_ben_001_append_result_writes_one_json_line_per_record(tmp_path: Path) -> None:
    path = tmp_path / "results.jsonl"
    first = example()
    second = set_path(example(), "repetition", 1)

    append_result(path, first)
    append_result(path, second)

    text = path.read_text(encoding="utf-8")
    assert text.endswith("\n")
    lines = text.splitlines()
    assert len(lines) == 2
    assert [json.loads(line) for line in lines] == [first, second]
    for line in lines:
        validate_record(json.loads(line))


def test_ben_001_append_result_keeps_existing_lines(tmp_path: Path) -> None:
    path = tmp_path / "results.jsonl"
    existing = json.dumps(example()) + "\n"
    path.write_text(existing, encoding="utf-8")

    append_result(path, set_path(example(), "repetition", 1))

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0]) == example()


def test_ben_001_append_result_rejects_invalid_record_without_writing(tmp_path: Path) -> None:
    path = tmp_path / "results.jsonl"
    before = json.dumps(example()) + "\n"
    path.write_text(before, encoding="utf-8")

    with pytest.raises(ResultValidationError):
        append_result(path, delete_path(example(), "burden.approvals"))

    assert path.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("value", [math.nan, math.inf])
def test_ben_001_append_result_rejects_non_finite_numbers(tmp_path: Path, value: float) -> None:
    """NaN and Infinity are not JSON; a results file must stay parseable everywhere."""
    path = tmp_path / "results.jsonl"

    with pytest.raises(ResultValidationError):
        append_result(path, set_path(example(), "efficiency.cost_usd", value))

    assert not path.exists() or path.read_text(encoding="utf-8") == ""


def test_ben_001_append_result_does_not_change_the_callers_record(tmp_path: Path) -> None:
    record = example()
    snapshot = copy.deepcopy(record)
    append_result(tmp_path / "results.jsonl", record)
    assert record == snapshot


# --- raw files (transcripts, journal exports) -------------------------------------


def raw_entries() -> list[dict[str, Any]]:
    return [
        {"role": "user", "content": "Write release notes for the latest tag."},
        {"role": "assistant", "content": "Calling execute_code.", "tokens": 812},
    ]


def test_ben_001_write_raw_writes_jsonl_and_returns_its_reference(tmp_path: Path) -> None:
    from callgate_bench.results import write_raw

    ref = write_raw(tmp_path, "mcpmark-task-C2-r0", raw_entries())

    file = tmp_path / "raw" / "mcpmark-task-C2-r0.jsonl"
    data = file.read_bytes()
    assert ref == {
        "path": "raw/mcpmark-task-C2-r0.jsonl",
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    lines = data.decode("utf-8").splitlines()
    assert [json.loads(line) for line in lines] == raw_entries()
    record = example()
    record["transcript"] = ref
    record["journal"] = write_raw(tmp_path, "mcpmark-task-C2-r0.journal", [{"seq": 1}])
    validate_record(record)


@pytest.mark.parametrize("name", ["", "..", "../evil", "a/b", "a\\b", ".hidden", "x/../y"])
def test_ben_001_write_raw_rejects_names_that_leave_raw(tmp_path: Path, name: str) -> None:
    from callgate_bench.results import write_raw

    results = tmp_path / "results"
    results.mkdir()
    with pytest.raises(ValueError):
        write_raw(results, name, raw_entries())

    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_ben_001_write_raw_never_overwrites(tmp_path: Path) -> None:
    """An earlier record holds the hash of the existing file."""
    from callgate_bench.results import write_raw

    write_raw(tmp_path, "attempt-1", raw_entries())
    before = (tmp_path / "raw" / "attempt-1.jsonl").read_bytes()

    with pytest.raises(FileExistsError):
        write_raw(tmp_path, "attempt-1", [{"role": "user", "content": "other"}])

    assert (tmp_path / "raw" / "attempt-1.jsonl").read_bytes() == before


def test_ben_001_write_raw_leaves_no_file_on_failure(tmp_path: Path) -> None:
    from callgate_bench.results import write_raw

    with pytest.raises(ValueError):
        write_raw(tmp_path, "attempt-1", [{"ok": 1}, {"cost": math.nan}])

    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []
