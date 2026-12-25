"""Results format: one JSON line per task attempt, validated against a schema."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from functools import cache
from os import PathLike
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from callgate_bench.config import CONDITIONS

SCHEMA_VERSION = 3
# Records of schema 2, written before the timing fields (#445), are still
# read: `validate_record` takes either, `append_result` writes only 3.
READABLE_VERSIONS = (2, 3)

# callgate's code-mode meta-tools (interface.md, "MCP surface").
META_TOOLS = ("search_tools", "get_tool", "call_tool", "execute_code", "resume_run")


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


# A path relative to the results directory that stays inside it: no leading
# "/", no "." or ".." segment, no empty segment, no backslash.
_RELATIVE_PATH = r"^(?:(?!\.\.?/)[^/\\]+/)*(?!\.\.?$)[^/\\]+$"

# A raw file (transcript or journal export) the record points to.
_RAW_FILE: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "pattern": _RELATIVE_PATH},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": ["path", "sha256"],
    "additionalProperties": False,
}

_COUNT = {"type": "integer", "minimum": 0}
_COUNT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
_BOOL_OR_NULL = {"type": ["boolean", "null"]}
_NAME = {"type": "string", "minLength": 1}

# The efficiency fields of schema 3 (#445): milliseconds by where they went,
# callgate's own (C2, C3) and the approvals' wait (C3), the cache reads, and
# the 1-minute load at the attempt's start and end.
_LOAD = {"type": ["number", "null"], "minimum": 0}
_TIMING: dict[str, Any] = {
    "model_ms": {"type": "integer", "minimum": 0},
    "tool_ms": {"type": "integer", "minimum": 0},
    "harness_ms": {"type": "integer", "minimum": 0},
    "callgate_ms": {"type": ["integer", "null"], "minimum": 0},
    "approval_wait_ms": {"type": ["integer", "null"], "minimum": 0},
    "cached_input_tokens": {"type": "integer", "minimum": 0},
    "load_1m_start": _LOAD,
    "load_1m_end": _LOAD,
    # Why `callgate_ms` is null when the journal and the runner disagree;
    # the record keeps its grade (the delta read of #473).
    "timing_error": {"type": ["string", "null"]},
}
# Outside the latency (#482), optional so records from before stay valid:
# the catalog's load by the harness's own call, and the setup before the
# model's first request.
_OUTSIDE = {
    "catalog_ms": {"type": ["integer", "null"], "minimum": 0},
    "setup_ms": {"type": ["integer", "null"], "minimum": 0},
    "after_ms": {"type": ["integer", "null"], "minimum": 0},
}

# What a model called through callgate in one attempt (#142): each meta-tool
# call in order, with the tool it named (`call_tool`, `get_tool`) or a
# script made (`execute_code`); the route, which is the first `call_tool` or
# `execute_code`; and callgate's run ids.
_ROUTING: dict[str, Any] = {
    "type": "object",
    "properties": {
        "calls": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "meta_tool": {"enum": list(META_TOOLS)},
                    "tool": {"type": ["string", "null"], "minLength": 1},
                },
                "required": ["meta_tool", "tool"],
                "additionalProperties": False,
            },
        },
        "route": {"enum": ["call_tool", "execute_code", None]},
        "first_was_call_tool": {"type": "boolean"},
        "run_ids": {"type": "array", "items": _NAME},
        # A response reached `max_tokens` after the route was taken: the
        # attempt still counts (#143). Missing in records written before it.
        "cut_off": {"type": "boolean"},
    },
    "required": ["calls", "route", "first_was_call_tool", "run_ids"],
    "additionalProperties": False,
}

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
            # The cache's parts of the input (item 1 on #12) are in every
            # record the harness writes now; one written before has none.
            "efficiency": {
                **_object(
                    {
                        "input_tokens": _COUNT,
                        "output_tokens": _COUNT,
                        "round_trips": _COUNT,
                        "latency_ms": {"type": "number", "minimum": 0},
                        "cost_usd": {"type": "number", "minimum": 0},
                    }
                ),
                "properties": {
                    "input_tokens": _COUNT,
                    "output_tokens": _COUNT,
                    "round_trips": _COUNT,
                    "latency_ms": {"type": "number", "minimum": 0},
                    "cost_usd": {"type": "number", "minimum": 0},
                    "cache_write_input_tokens": _COUNT,
                    "cache_read_input_tokens": _COUNT,
                    # What the host said it charged, where it says (M4 of
                    # the review of #450), and the judge's own usage (M3).
                    "reported_cost_usd": {"type": "number", "minimum": 0},
                    "judge_input_tokens": _COUNT,
                    "judge_output_tokens": _COUNT,
                    "judge_cost_usd": {"type": "number", "minimum": 0},
                    # The judge's request time (#445 follow-up), apart from
                    # the harness's.
                    "judge_ms": {"type": "integer", "minimum": 0},
                    # C3's approvals' whole wait, unclipped, beside
                    # `approval_wait_ms` (#445 follow-up); optional, so
                    # records from before it stay valid.
                    "approval_wait_whole_ms": {"type": ["integer", "null"], "minimum": 0},
                    # Where the attempt's time went, and what it ran under
                    # (#445): see docs/benchmark/plan.md, "Efficiency".
                    **_TIMING,
                    **_OUTSIDE,
                },
            },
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
            "routing": {
                "description": "How the model used callgate; null without callgate in the path.",
                "anyOf": [_ROUTING, {"type": "null"}],
            },
            "server_calls": {
                "description": (
                    "Every tools/call the suite's servers received, one"
                    " {server, tool, arguments} line each; null where they record none."
                ),
                "anyOf": [_RAW_FILE, {"type": "null"}],
            },
            "journal": {
                "description": (
                    "The callgate journal export, one `callgate runs show --json`"
                    " document per run; null without callgate in the path."
                ),
                "anyOf": [_RAW_FILE, {"type": "null"}],
            },
            "transcript": {
                "description": "The full model transcript.",
                **_RAW_FILE,
            },
        }
    ),
}

# Optional, so records from before it stay valid: the attempt directory the
# runner kept under raw/ for a utility suite (BEN-002), one {path, sha256}
# line per file, which the suite's grader graded and `bench regrade` reads.
_SCHEMA["properties"]["attempt_files"] = {
    "description": (
        "The files of the attempt directory kept under raw/, one {path, sha256} line"
        " each; absent or null where the runner keeps none."
    ),
    "anyOf": [_RAW_FILE, {"type": "null"}],
}


# Optional: each `callgate serve` the attempt started and how it ended
# (#441, criterion 5), one line each under raw/; absent where it started none.
_SCHEMA["properties"]["serves"] = {
    "description": (
        "Each callgate serve the attempt started: pid, start and end times, exit code or"
        " signal, and whether the runner had to kill it, one line each under raw/."
    ),
    **_RAW_FILE,
}


# Optional: the outside text a harness error rests on (a stderr tail, a
# provider's message), kept apart from the harness's own sentence, and cut
# to size and hash by `bench export` (X1 of the review of #450).
_SCHEMA["properties"]["harness_detail"] = {"type": ["string", "null"]}

# Optional, present only for an attempt that went through the egress proxy
# (#450): the hosts it reached, and how many requests the proxy refused,
# which for an open-web suite is counted, not a harness error.
_SCHEMA["properties"]["egress"] = _object(
    {
        "reached": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "refused": _COUNT,
    }
)


# Schema 3 requires every timing field (#445).
_SCHEMA["properties"]["efficiency"]["required"] = [
    *_SCHEMA["properties"]["efficiency"]["required"],
    *_TIMING,
]
# `callgate_ms` is a figure only in C2 and C3, which run callgate, and the
# approvals' wait only in C3; anywhere else each is null (fix 2 of the
# review of #473).
_SCHEMA["allOf"] = [
    {
        "if": {"properties": {"condition": {"not": {"const": "C3"}}}},
        "then": {"properties": {"efficiency": {"not": {"required": ["approval_wait_whole_ms"]}}}},
    },
    {
        "if": {"properties": {"condition": {"not": {"enum": ["C2", "C3"]}}}},
        "then": {"properties": {"efficiency": {"properties": {"callgate_ms": {"type": "null"}}}}},
    },
    {
        "if": {"properties": {"condition": {"not": {"const": "C3"}}}},
        "then": {
            "properties": {"efficiency": {"properties": {"approval_wait_ms": {"type": "null"}}}}
        },
    },
]


# An attempt the round did not run because it stopped part-way through the
# attempt's task (`order = "task"`, #445): marked by this fixed code, never
# by its sentence. It sent nothing and costs nothing, and only it has no
# transcript.
NOT_RUN = "round_stopped"
_SCHEMA["properties"]["not_run"] = {
    "description": (
        "Present only on an attempt not run because the round stopped part-way through its"
        " task: the fixed code round_stopped."
    ),
    "const": NOT_RUN,
}
_SCHEMA["properties"]["stopped_round"] = {
    "description": (
        "Present only on the attempt the round stopped in (a request that could pass a cap,"
        " the ledger): true."
    ),
    "const": True,
}
_SCHEMA["properties"]["transcript"] = {
    "description": "The full model transcript; null only for an attempt not run.",
    "anyOf": [_RAW_FILE, {"type": "null"}],
}
_SCHEMA["allOf"].append(
    {
        "if": {"not": {"required": ["not_run"]}},
        "then": {"properties": {"transcript": _RAW_FILE}},
    }
)


def result_schema() -> dict[str, Any]:
    """Return the JSON Schema (draft 2020-12) for one result record."""
    return copy.deepcopy(_SCHEMA)


def _schema_of(version: int) -> dict[str, Any]:
    """The schema of records of ``version``: 3 requires the timing fields
    (#445); 2, written before them, has none of them required."""
    schema = copy.deepcopy(_SCHEMA)
    if version != SCHEMA_VERSION:
        schema["properties"]["schema_version"] = {"const": version}
        efficiency = schema["properties"]["efficiency"]
        efficiency["required"] = [k for k in efficiency["required"] if k not in _TIMING]
        # Which conditions have a callgate time is schema 3's rule (fix 2 of
        # the review of #473); schema 2 had no such figure.
        schema.pop("allOf", None)
        # Every attempt of schema 2 ran, with its transcript.
        schema["properties"]["transcript"] = _RAW_FILE
        schema["properties"].pop("not_run")
        schema["properties"].pop("stopped_round")
    return schema


@cache
def _validator(version: int = SCHEMA_VERSION) -> Draft202012Validator:
    schema = _schema_of(version)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_record(record: dict[str, Any]) -> None:
    """Raise ``ResultValidationError`` if ``record`` is not a valid result
    record of a schema the bench still reads (``READABLE_VERSIONS``)."""
    version = record.get("schema_version") if isinstance(record, dict) else None
    _to_line(record, version if version in READABLE_VERSIONS else SCHEMA_VERSION)


def append_result(path: str | PathLike[str], record: dict[str, Any]) -> None:
    """Validate ``record`` as the current schema and append it to the JSON
    Lines file at ``path``."""
    line = _to_line(record)
    with open(path, "a", encoding="utf-8") as file:
        file.write(line)


def _to_line(record: dict[str, Any], version: int = SCHEMA_VERSION) -> str:
    """The record as one compact JSON line, after full validation."""
    error = best_match(_validator(version).iter_errors(record))
    if error is not None:
        where = "/".join(str(part) for part in error.absolute_path) or "record"
        raise ResultValidationError(f"{where}: {error.message}")
    try:
        text = json.dumps(record, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except ValueError as err:  # NaN or Infinity: not JSON
        raise ResultValidationError(f"record: {err}") from None
    return text + "\n"


# A raw file name: an attempt id, optionally with a suffix such as ".journal".
_RAW_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def write_raw(results_dir: str | PathLike[str], name: str, entries: list[Any]) -> dict[str, str]:
    """Write ``entries`` to ``<results_dir>/raw/<name>.jsonl``, one JSON line each.

    Returns the reference a record stores (``{"path": "raw/<name>.jsonl",
    "sha256": <hex of the file's bytes>}``). Raises ``ValueError`` for a name
    that would leave ``raw/`` or for entries that are not JSON (NaN, Infinity),
    and ``FileExistsError`` rather than overwrite a file an earlier record
    points to. A failed write leaves no file behind.
    """
    if not _RAW_NAME.fullmatch(name) or ".." in name:
        raise ValueError(
            f"invalid raw file name {name!r}: use letters, digits, '.', '_' and '-',"
            " starting with a letter or digit"
        )
    try:
        lines = [
            json.dumps(entry, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            for entry in entries
        ]
    except (TypeError, ValueError) as err:
        raise ValueError(f"raw file {name!r}: an entry is not JSON: {err}") from None
    data = "".join(line + "\n" for line in lines).encode("utf-8")

    raw = Path(results_dir) / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    target = raw / f"{name}.jsonl"
    # Write a private temporary file, then link it into place: the link fails
    # if the target exists, and readers never see a half-written file.
    temporary = raw / f".{name}.{os.getpid()}.tmp"
    try:
        with open(temporary, "xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.link(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return {
        "path": f"raw/{name}.jsonl",
        "sha256": hashlib.sha256(data).hexdigest(),
    }
