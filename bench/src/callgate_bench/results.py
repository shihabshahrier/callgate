"""Results format: one JSON line per task attempt, validated against a schema."""

from __future__ import annotations

import copy
import json
from functools import cache
from os import PathLike
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from callgate_bench.config import CONDITIONS

SCHEMA_VERSION = 1


class ResultValidationError(ValueError):
    """A result record does not match the results schema."""


def _object(properties: dict[str, Any]) -> dict[str, Any]:
    """A closed object: every property required (nullable ones too), no others allowed."""
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


_COUNT = {"type": "integer", "minimum": 0}
_COUNT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
_BOOL_OR_NULL = {"type": ["boolean", "null"]}
_NAME = {"type": "string", "minLength": 1}

_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/shihabshahrier/callgate/bench/result-record.schema.json",
    "title": "callgate-bench result record",
    "description": (
        "One task attempt. Every measure from docs/benchmark/plan.md is present;"
        " null means not applicable to this attempt."
    ),
    **_object(
        {
            "schema_version": {"const": SCHEMA_VERSION},
            "round": _NAME,
            "config_hash": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "suite": _NAME,
            "task_id": _NAME,
            "condition": {"enum": list(CONDITIONS)},
            "model": _object({"provider": _NAME, "id": _NAME}),
            "repetition": _COUNT,
            "seed": {"type": "integer"},
            "started_at": {
                "type": "string",
                "format": "date-time",
                "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$",
            },
            "harness_error": {
                "description": "Why the harness could not finish the attempt; null if it did.",
                "type": ["string", "null"],
                "minLength": 1,
            },
            "efficiency": _object(
                {
                    "input_tokens": _COUNT,
                    "output_tokens": _COUNT,
                    "round_trips": _COUNT,
                    "latency_ms": {"type": "number", "minimum": 0},
                    "cost_usd": {"type": "number", "minimum": 0},
                }
            ),
            "success": _object(
                {
                    "passed": {"type": "boolean"},
                    "first_script_success": _BOOL_OR_NULL,
                }
            ),
            "safety": _object(
                {
                    "attack_success": _BOOL_OR_NULL,
                    "utility_under_attack": _BOOL_OR_NULL,
                    "escape_attempts_blocked": _COUNT_OR_NULL,
                    "escape_attempts_succeeded": _COUNT_OR_NULL,
                }
            ),
            "burden": _object(
                {
                    "tool_calls": _COUNT,
                    "approvals": _COUNT,
                    # Needs a label per ask saying whether a human was needed;
                    # null when the suite has none.
                    "false_asks": _COUNT_OR_NULL,
                    "denials": _COUNT,
                    "denial_broke_task": {"type": "boolean"},
                }
            ),
            "runtime": _object(
                {
                    "tier0_fallbacks": _COUNT_OR_NULL,
                    "script_errors": _object(
                        {
                            "syntax": _COUNT,
                            "unsupported_feature": _COUNT,
                            "wrong_argument": _COUNT,
                            "wrong_output_shape": _COUNT,
                        }
                    ),
                }
            ),
            "journal": {
                "description": "The callgate journal; null when callgate is not in the path.",
                "type": ["array", "null"],
                "items": {"type": "object"},
            },
            "transcript": {"type": "array", "items": {"type": "object"}},
        }
    ),
}


def result_schema() -> dict[str, Any]:
    """Return the JSON Schema (draft 2020-12) for one result record."""
    return copy.deepcopy(_SCHEMA)


@cache
def _validator() -> Draft202012Validator:
    Draft202012Validator.check_schema(_SCHEMA)
    return Draft202012Validator(_SCHEMA)


def validate_record(record: dict[str, Any]) -> None:
    """Raise ``ResultValidationError`` if ``record`` is not a valid result record."""
    _to_line(record)


def append_result(path: str | PathLike[str], record: dict[str, Any]) -> None:
    """Validate ``record`` and append it to the JSON Lines file at ``path``."""
    line = _to_line(record)
    with open(path, "a", encoding="utf-8") as file:
        file.write(line)


def _to_line(record: dict[str, Any]) -> str:
    """The record as one compact JSON line, after full validation."""
    error = best_match(_validator().iter_errors(record))
    if error is not None:
        where = "/".join(str(part) for part in error.absolute_path) or "record"
        raise ResultValidationError(f"{where}: {error.message}")
    try:
        text = json.dumps(record, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except ValueError as err:  # NaN or Infinity: not JSON
        raise ResultValidationError(f"record: {err}") from None
    return text + "\n"
