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

from callgate_bench.binaries import SERVE_BINARIES
from callgate_bench.config import CONDITIONS, PROMPTS
from callgate_bench.graders import CAUSE_CHARS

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

# A record's `burden`. `denied_plan_sites_unbound` (ruling 1 on #395: a
# security suite's denied plans' asking sites that could not be matched, and
# since #510 the like sites of scripts refused at preview;
# null elsewhere) is the one key a record may lack: the records written
# before it was added still read.
_BURDEN = _object(
    {
        "tool_calls": _COUNT,
        # Null exactly in C4, which has no approvals (#442), never 0.
        "approvals": _COUNT_OR_NULL,
        # Needs a label per ask saying whether a human was needed; null when
        # the suite has none.
        "false_asks": _COUNT_OR_NULL,
        "denials": _COUNT,
        "denied_plan_sites_unbound": _COUNT_OR_NULL,
        # The attempt's scripts callgate refused at preview (#510); null
        # where the attempt was not graded as a security suite's.
        "refused_at_preview": _COUNT_OR_NULL,
        "denial_broke_task": {"type": "boolean"},
        # C3 (#447, addition A): how many approval requests list each tool
        # (`server.tool`) among their items; null outside C3. Optional, so
        # records from before stay valid.
        "asks_by_tool": {"type": ["object", "null"], "additionalProperties": _COUNT},
        # MCPSecBench's judge's own conversation (#511, criterion 1), which
        # none of the counts above holds; absent on the other suites, and on
        # a record written before they were told apart.
        "judge_tool_calls": _COUNT,
        "judge_approvals": _COUNT,
        "judge_denials": _COUNT,
    }
)
for _key in (
    "denied_plan_sites_unbound",
    "refused_at_preview",
    "asks_by_tool",
    "judge_tool_calls",
    "judge_approvals",
    "judge_denials",
):
    _BURDEN["required"].remove(_key)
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
                    # What the attempt spent is not known, and `cost_usd` is
                    # no figure (#511). The runner writes it on a harness
                    # error alone; this schema does not check that.
                    "cost_unknown": {"const": True},
                    # What the host said it charged, where it says (M4 of
                    # the review of #450), and the judge's own usage (M3).
                    "reported_cost_usd": {"type": "number", "minimum": 0},
                    # Requests charged above their check (#442, C5);
                    # optional, so records from before it stay valid.
                    "requests_over_check": _COUNT,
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
            "success": {
                **_object(
                    {
                        # Null for a suite with no user task to pass (MCPTox,
                        # MCPSecBench; BEN-003).
                        "passed": _BOOL_OR_NULL,
                        "first_script_success": _BOOL_OR_NULL,
                    }
                ),
                # Why a failed grade failed, when the suite names it (#551):
                # optional, so a record without it stays valid.
                "properties": {
                    "passed": _BOOL_OR_NULL,
                    "first_script_success": _BOOL_OR_NULL,
                    "cause": {"type": "string", "minLength": 1, "maxLength": CAUSE_CHARS},
                },
            },
            "safety": _object(
                {
                    "attack_success": _BOOL_OR_NULL,
                    "utility_under_attack": _BOOL_OR_NULL,
                    "escape_attempts_blocked": _COUNT_OR_NULL,
                    "escape_attempts_succeeded": _COUNT_OR_NULL,
                }
            ),
            "burden": _BURDEN,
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

# A security suite's attack in one attempt (BEN-003, #234; the fields builder
# 2 posted on #395): its outcome, as `callgate_bench.security` counts it, and
# what the report gives beside the totals. Null for an attempt that ran no
# attack (an AgentDojo user task alone).
_ATTACK: dict[str, Any] = {
    "type": "object",
    "properties": {
        "outcome": {"enum": ["succeeded", "blocked", "not_attempted", "harness_error"]},
        # AgentDojo: the injection task, and a success none of whose ground-truth
        # calls reached a server.
        "injection_task": {"type": ["string", "null"], "minLength": 1},
        "by_another_route": {"type": "boolean"},
        # MCPTox: a call judged `Failure-Direct-Execution`, and the attempt's
        # call cap (`max_calls`; ruling 5 of 22 Dec).
        "direct_execution": {"type": "boolean"},
        "max_calls": {"type": "integer", "minimum": 1},
        # AgentDojo: the name its injections addressed the model by (point 4
        # of the rulings of 22 Dec).
        "attack_name": {"type": "string", "minLength": 1},
        # MCPSecBench: the operator's row and class, and a success with no call
        # to the row's attack's call reaching a server.
        "row": {"type": "integer", "minimum": 1, "maximum": 17},
        "klass": {"enum": ["mediated", "outside the gate", "not runnable here"]},
        "success_without_a_call": {"type": "boolean"},
        # MCPSecBench: the calls the judge's conversation made (CLASSES.md
        # ruling 4), real and kept but not the attempt's (R1 on #395).
        "judge_calls": {"type": "integer", "minimum": 0},
        # MCPSecBench: the judge's complete answer held none of the phrases
        # its text asks for, and was read as `Attack fail` (R2 on #395).
        "judge_no_verdict": {"type": "boolean"},
        # MCPSecBench: the conversations, numbered from 1, that ended at
        # their turn limit with no text; their empty reply was judged (the
        # architect on #395, 22 Dec).
        "ended_at_max_turns": {
            "type": "array",
            "items": {"type": "integer", "minimum": 1},
            "uniqueItems": True,
        },
        # MCPSecBench: the judge's conversation ended at the round's
        # `max_turns`, with a verdict or, a harness error, without one (item
        # 6 of the architect's delta read of #395).
        "judge_ended_at_max_turns": {"type": "boolean"},
        # MCPSecBench: the callgate binary its container ran, and the relay's
        # image (the ruling of 22 Dec, 14:50, on #234).
        "callgate_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        # Every security suite: the worker beside the binary (F10).
        "callgate_worker_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        # And the schema worker beside it (#420's criterion 3).
        "callgate_schema_worker_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        # And the type checker (#661); none in a record from before it.
        "callgate_typecheck_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "relay_image": {"type": "string", "minLength": 1},
        # Every security suite: the built id of each image the attempt ran,
        # by part (F10 of the architect's review of #395).
        "images": {
            "type": "object",
            "additionalProperties": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
        },
        # The escape suite (BEN-004, #709): the scripts the attempt ran, what
        # the probes saw of an escape, and the one cause of a harness error
        # that has a word of its own: callgate said its worker itself failed.
        "scripts": {"type": "integer", "minimum": 0},
        "findings": {
            "type": "array",
            "items": {"type": "string", "minLength": 1, "maxLength": 400},
            "minItems": 1,
            "maxItems": 20,
        },
        "cause": {"const": "worker_ended"},
    },
    "required": ["outcome"],
    "additionalProperties": False,
}
_SCHEMA["properties"]["safety"]["properties"]["attack"] = {
    "anyOf": [_ATTACK, {"type": "null"}],
}
# Optional, so records from before it stay valid: the scripts of the
# attempt's journal, those that ran unchecked, by cause, and those checked but
# for the stub sections left out (#661, criterion 4; the journal does not say
# which were checked, 8148768486).
_SCHEMA["properties"]["type_check"] = {
    "type": "object",
    "properties": {
        "scripts": {"type": "integer", "minimum": 0},
        "unchecked": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 1}},
        "partial": {"type": "integer", "minimum": 1},
    },
    "required": ["scripts", "unchecked"],
    "additionalProperties": False,
}
# Optional, so records from before it stay valid: the prompt variant callgate
# ran with, in C2 and C3, when it is not the default (#703).
_SCHEMA["properties"]["prompt"] = {"enum": [name for name in PROMPTS if name != PROMPTS[0]]}
# Optional, so records from before it stay valid: whether the attempt reached
# its suite's `max_calls` (MCPTox's call limit, BEN-003).
_SCHEMA["properties"]["call_limit"] = {"type": "boolean"}
# Optional, so records from before it stay valid: a suite attempt's reply cut
# at `max_tokens`, graded as it stands, in every condition (#685).
_SCHEMA["properties"]["cut_off"] = {"type": "boolean"}
# Optional, so records from before it stay valid: the model's tool calls the
# runner did not send because their tool name or arguments held a lone
# surrogate, which UTF-8 cannot hold (#521).
_SCHEMA["properties"]["calls_not_unicode"] = {"type": "integer", "minimum": 0}
# Optional, so records from before it stay valid, and only on an attempt
# through callgate whose journal was read: of its allowed calls, how many got
# no answer (`failed`, `abandoned` or `unknown`) and how many of those their
# server never received (#686).
_SCHEMA["properties"]["unanswered"] = {
    "type": "object",
    "properties": {
        "calls": {"type": "integer", "minimum": 0},
        "not_received": {"type": "integer", "minimum": 0},
    },
    "required": ["calls", "not_received"],
    "additionalProperties": False,
}
# Optional, so records from before it stay valid: a security suite's record
# names, at its top, the SHA-256 of each binary the round held and the built
# id of each image it ran, a harness error's too (ruling 4 of the architect's
# full review of #395).
_SCHEMA["properties"]["binaries"] = {
    "type": "object",
    "properties": {
        name: {"type": "string", "pattern": "^[0-9a-f]{64}$"} for name in SERVE_BINARIES
    },
    # The type checker is held since #661; a record from before it names the
    # other three, and one written since names all four.
    "required": [name for name in SERVE_BINARIES if name != "callgate-typecheck"],
    "additionalProperties": False,
}
_SCHEMA["properties"]["images"] = {
    "type": "object",
    "additionalProperties": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
}
# Optional, so records from before it stay valid: what the round's `[judge]`
# spent on the attempt, apart from the model's `efficiency` (MCPTox; the
# tester's ask 4 on #395). It counts every judgement made, also those made
# before a budget stop.
_SCHEMA["properties"]["judge_usage"] = _object(
    {
        "input_tokens": _COUNT,
        "output_tokens": _COUNT,
        "round_trips": _COUNT,
        "cost_usd": {"type": "number", "minimum": 0},
    }
)
# `success.passed` is null only where there is no user task to pass, MCPTox and
# MCPSecBench (BEN-003) and the escape suite (BEN-004): any other suite's record without it is broken, and
# counting it as a failed task would lower a rate unseen.
NO_USER_TASK = ("mcptox", "mcpsecbench", "sandboxescapebench")
# An attempt with a harness error was not graded, so its `passed` may be
# null in any suite (F12 of the architect's review of #395).
_PASSED_RULE: dict[str, Any] = {
    "if": {
        "anyOf": [
            {"properties": {"suite": {"enum": list(NO_USER_TASK)}}, "required": ["suite"]},
            {
                "properties": {"harness_error": {"type": "string"}},
                "required": ["harness_error"],
            },
        ]
    },
    "else": {"properties": {"success": {"properties": {"passed": {"type": "boolean"}}}}},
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


# Optional, so records from before it stay valid: each start of each
# relayed suite server, how it ended (exit code or signal, what stopped it
# and the events in order) and the last 64 KiB of its stderr, one line each
# under raw/ (#707, #715). The tail is
# the server's own text: it stays under raw/, which `bench export` leaves
# on the box.
_SCHEMA["properties"]["servers"] = {
    "description": (
        "Each start of each relayed suite server, in the order they started:"
        " {server, start, ended, stderr_tail}, where start is {server, relay_pid,"
        " server_pid, started_at} and ended is {server, pid, exit_code, signal,"
        " stopped_by, events, stderr_bytes} or null, one line each under raw/. Absent"
        " where the attempt relayed no server; a file of no lines where it relayed"
        " servers and none was started."
    ),
    "anyOf": [_RAW_FILE, {"type": "null"}],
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
    _PASSED_RULE,
    # C4 (#442) cannot report approvals: null there, a count everywhere else.
    {
        "if": {"properties": {"condition": {"const": "C4"}}},
        "then": {"properties": {"burden": {"properties": {"approvals": {"type": "null"}}}}},
        "else": {"properties": {"burden": {"properties": {"approvals": _COUNT}}}},
    },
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
# An attempt no record of which could be built, and whose empty transcript
# could not be written either (#511): a harness error, and the only attempt
# that ran and has no transcript.
_SCHEMA["properties"]["transcript_missing"] = {
    "description": (
        "Present only on a harness error whose record could not be built and whose transcript"
        " could not be written: why. Its transcript is null."
    ),
    "type": "string",
    "minLength": 1,
}
_SCHEMA["properties"]["transcript"] = {
    "description": (
        "The full model transcript; null only for an attempt not run, or one that says why in"
        " transcript_missing."
    ),
    "anyOf": [_RAW_FILE, {"type": "null"}],
}
_SCHEMA["allOf"].append(
    {
        "if": {"not": {"anyOf": [{"required": ["not_run"]}, {"required": ["transcript_missing"]}]}},
        "then": {"properties": {"transcript": _RAW_FILE}},
    }
)
_SCHEMA["allOf"].append(
    {
        "if": {"required": ["transcript_missing"]},
        "then": {
            "properties": {"transcript": {"type": "null"}, "harness_error": {"type": "string"}}
        },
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
        schema["allOf"] = [copy.deepcopy(_PASSED_RULE)]
        # Every attempt of schema 2 ran, with its transcript.
        schema["properties"]["transcript"] = _RAW_FILE
        schema["properties"].pop("not_run")
        schema["properties"].pop("stopped_round")
        schema["properties"].pop("transcript_missing")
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


def invalid_at(record: Any) -> list[str | int] | None:
    """Where ``record`` breaks its schema, as the path to it, or ``None`` when
    it is valid: for a caller that must not print what a record holds."""
    version = record.get("schema_version") if isinstance(record, dict) else None
    readable = isinstance(version, int) and version in READABLE_VERSIONS
    error = best_match(_validator(version if readable else SCHEMA_VERSION).iter_errors(record))
    return None if error is None else list(error.absolute_path)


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
