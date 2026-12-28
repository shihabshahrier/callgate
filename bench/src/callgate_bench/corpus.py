"""``bench corpus RESULTS OUT``: every ``execute_code`` script of a round's
C2 and C3 dogfood attempts, for the type checker's corpus (#471, EXE-005).

The routing round's scripts are what a model really writes against
callgate's own fixture servers. The type checker must refuse none that ran
correctly (criterion 5 of #251), so they become its corpus: one JSON line
per script, with the round, the task, the condition, the model, the
attempt (its repetition), the script's place among the attempt's
``execute_code`` calls, and how its run ended. Nothing else of a transcript
goes with it: no tool result, and no model text but the script.

A transcript is model output (the architect's answer on #471,
8076031570), so it is read strictly and within bounds:

- ``results.jsonl`` and each transcript have a size cap, read before the
  file is, and a round has a cap on its scripts. A script is read up to
  1 MiB (``MAX_SCRIPT_BYTES``), so rounds recorded before #580 still read.
  callgate runs at most 64 KiB and refuses a longer script with
  ``limit_exceeded``, which the call's record shows;
- a transcript is the one its record names: its path comes from the
  validated record, never from a transcript. It stays inside the results
  directory, and its SHA-256 is the record's;
- each line is strict JSON (UTF-8, no ``NaN``, no key twice, nesting
  bounded by the decoder), a JSON object of a kind the runner writes. A
  ``tool`` entry, the only kind read, has exactly the fields the runner
  writes;
- nothing in a transcript is run. A script is only ever text here.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The most bytes of ``results.jsonl`` read.
MAX_RESULTS_BYTES = 64 * 1024 * 1024
# The most bytes of one transcript read.
MAX_TRANSCRIPT_BYTES = 64 * 1024 * 1024
# The longest script read, in bytes of UTF-8: 1 MiB, callgate's cap on a
# script before #580, so rounds recorded before it still read. callgate runs
# at most 64 KiB since #580 (`callgate_proto::MAX_SCRIPT_BYTES`) and refuses a
# longer script with `limit_exceeded`, which the call's record shows; the
# harness's cap bounds what it reads of a transcript, not what callgate runs
# (the architect's 8118970469 on #580).
MAX_SCRIPT_BYTES = 1024 * 1024
# The most scripts one round gives.
MAX_SCRIPTS = 10_000

# The conditions with callgate's code mode in the path.
CONDITIONS = ("C2", "C3")
# The suite whose tasks and servers are callgate's own.
SUITE = "dogfood"
# The tool whose calls carry a script.
SCRIPT_TOOL = "execute_code"

# The kinds of entry the runner writes into a transcript (`runner.py`).
KINDS = frozenset(
    {
        "start",
        "unanswered",
        "response",
        "tool",
        "call_limit",
        "max_turns",
        "pauses_in_a_row",
        "end",
        "catalog",
    }
)
# The fields of a `tool` entry, as `Runner.call` writes them: a call with no
# arguments (a tool the runner does not know), a `result`, or an `error`
# with `cut` when the runner stopped waiting.
TOOL_FIELDS = frozenset({"kind", "name", "arguments", "result", "error", "ms", "window", "cut"})
# A code in callgate's error answer (DX-002): `snake_case`.
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


class CorpusError(ValueError):
    """The round cannot be read as the runner writes one."""


@dataclass
class Corpus:
    """What a round gives: its scripts in order, the ``execute_code`` calls
    with no script (arguments callgate refused), and the attempts read."""

    scripts: list[dict[str, Any]] = field(default_factory=list)
    without_script: int = 0
    attempts: int = 0


def extract(results: Path) -> Corpus:
    """The scripts of ``results``, a `bench run --results` directory, in
    order of task, condition, model, repetition and call."""
    from callgate_bench.report import ReportError, read_records

    _within(results / "results.jsonl", MAX_RESULTS_BYTES)
    try:
        records = read_records(results)
    except ReportError as err:
        raise CorpusError(str(err)) from None
    root = results.resolve()
    corpus = Corpus()
    for record in records:
        if record["suite"] != SUITE or record["condition"] not in CONDITIONS:
            continue
        if record["transcript"] is None:
            # An attempt not run (#445): no transcript, no script.
            continue
        corpus.attempts += 1
        text = _transcript(results, root, record["transcript"])
        attempt = {
            "round": record["round"],
            "task_id": record["task_id"],
            "condition": record["condition"],
            "model": f"{record['model']['provider']}/{record['model']['id']}",
            "repetition": record["repetition"],
        }
        call = 0
        for number, line in enumerate(text.split("\n"), start=1):
            if not line.strip():
                continue
            where = f"{record['transcript']['path']}, line {number}"
            entry = _entry(line, where)
            if entry["kind"] != "tool" or entry["name"] != SCRIPT_TOOL:
                continue
            script = _script(entry, where)
            if script is None:
                corpus.without_script += 1
                continue
            call += 1
            if len(corpus.scripts) >= MAX_SCRIPTS:
                raise CorpusError(f"the round has more than {MAX_SCRIPTS} scripts")
            ended, code = _ended(entry)
            corpus.scripts.append(
                {**attempt, "call": call, "ended": ended, "code": code, "script": script}
            )
    corpus.scripts.sort(
        key=lambda s: (s["task_id"], s["condition"], s["model"], s["repetition"], s["call"])
    )
    return corpus


def write(corpus: Corpus, out: Path) -> None:
    """Writes ``corpus``'s scripts to ``out``, a new file, one JSON line each."""
    lines = "".join(
        json.dumps(script, ensure_ascii=False, separators=(",", ":")) + "\n"
        for script in corpus.scripts
    )
    with out.open("x", encoding="utf-8") as file:
        file.write(lines)


def _within(path: Path, cap: int) -> None:
    """Refuses ``path`` when it holds more than ``cap`` bytes, before it is read."""
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return  # `read_records` names what is missing.
    except OSError as err:
        raise CorpusError(f"cannot read {path}: {err}") from None
    if size > cap:
        raise CorpusError(f"{path} holds {size} bytes, more than {cap} bytes")


def _transcript(results: Path, root: Path, reference: dict[str, str]) -> str:
    """The transcript ``reference`` names: inside ``results``, within its
    cap, the bytes its record hashed, and UTF-8."""
    source = results / reference["path"]
    try:
        resolved = source.resolve(strict=True)
    except OSError as err:
        raise CorpusError(f"cannot read {source}: {err}") from None
    if not resolved.is_relative_to(root):
        raise CorpusError(f"{source} is outside the results directory {results}")
    _within(resolved, MAX_TRANSCRIPT_BYTES)
    try:
        with resolved.open("rb") as file:
            raw = file.read(MAX_TRANSCRIPT_BYTES + 1)
    except OSError as err:
        raise CorpusError(f"cannot read {source}: {err}") from None
    if len(raw) > MAX_TRANSCRIPT_BYTES:
        raise CorpusError(f"{source} holds more than {MAX_TRANSCRIPT_BYTES} bytes")
    if hashlib.sha256(raw).hexdigest() != reference["sha256"]:
        raise CorpusError(
            f"{source}'s SHA-256 is not the one its record names: it changed since the run"
        )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise CorpusError(f"{source} is not UTF-8: {err}") from None


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


#: How much of a transcript's own text a refusal shows.
SHOWN_CHARS = 80


def _shown(value: Any) -> str:
    """`value` as a refusal shows it. A string is shown as Python writes it
    (`!r`), so no control character or escape sequence of a transcript
    reaches the terminal, and cut to `SHOWN_CHARS`. A transcript is model
    output. Any other value shows only its type's name (`a list`): `repr`
    of a value nested deep can raise `RecursionError` where `json.loads`
    did not."""
    if not isinstance(value, str):
        name = type(value).__name__
        return f"{'an' if name[0] in 'aeiou' else 'a'} {name}"
    text = repr(value)
    return text if len(text) <= SHOWN_CHARS else f"{text[:SHOWN_CHARS]}..."


def _text(value: str, what: str, where: str) -> str:
    """`value`, refused unless it is Unicode text that UTF-8 can hold: a
    lone surrogate, which `json.loads` takes from a `\\ud800` escape,
    refuses the round."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise CorpusError(f"{where}: the {what} is not valid Unicode text") from None
    return value


def _no_key_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"{_shown(key)} twice")
        seen[key] = value
    return seen


def _entry(line: str, where: str) -> dict[str, Any]:
    """One transcript line: a JSON object of a kind the runner writes, and a
    `tool` entry with exactly the runner's fields."""
    try:
        entry = json.loads(line, parse_constant=_no_constant, object_pairs_hook=_no_key_twice)
    except RecursionError:
        raise CorpusError(f"{where} is nested deeper than the reader takes") from None
    except ValueError as err:
        reason = str(err)
        if reason.endswith("twice"):
            raise CorpusError(f"{where} names {reason}") from None
        raise CorpusError(f"{where.replace(', line', ': line')} is not JSON: {reason}") from None
    if not isinstance(entry, dict):
        raise CorpusError(f"{where} is not an object")
    kind = entry.get("kind")
    if kind is None:
        raise CorpusError(f"{where} has no kind")
    if not isinstance(kind, str) or kind not in KINDS:
        raise CorpusError(f"{where} is of an unknown kind {_shown(kind)}")
    if kind != "tool":
        return entry
    for name in entry:
        if name not in TOOL_FIELDS:
            raise CorpusError(f"{where}: a `tool` entry with the unknown field {_shown(name)}")
    if ("result" in entry) == ("error" in entry):
        raise CorpusError(f"{where}: a `tool` entry needs one of `result` and `error`, not both")
    if not isinstance(entry.get("name"), str):
        raise CorpusError(f"{where}: the tool's name is not a string")
    _text(entry["name"], "tool's name", where)
    if "arguments" in entry and not isinstance(entry["arguments"], dict):
        raise CorpusError(f"{where}: the call's arguments are not an object")
    if "result" in entry and not isinstance(entry["result"], dict):
        raise CorpusError(f"{where}: the call's result is not an object")
    return entry


def _script(entry: dict[str, Any], where: str) -> str | None:
    """The script of an `execute_code` call, or None when it has none (no
    arguments, or a `code` that is not a string: callgate refused it)."""
    code = entry.get("arguments", {}).get("code")
    if not isinstance(code, str):
        return None
    size = len(_text(code, "script", where).encode("utf-8"))
    if size > MAX_SCRIPT_BYTES:
        raise CorpusError(f"{where}: a script of {size} bytes, more than {MAX_SCRIPT_BYTES}")
    return code


def _ended(entry: dict[str, Any]) -> tuple[str, str | None]:
    """How the call's run ended: `completed`; `error` with callgate's code
    (None when its answer names none); or `no_answer`, when the runner got
    none (it stopped waiting, or the call failed in the protocol)."""
    if "error" in entry:
        return "no_answer", None
    result = entry["result"]
    if result.get("isError") is not True:
        return "completed", None
    structured = result.get("structuredContent")
    code = structured.get("code") if isinstance(structured, dict) else None
    return "error", code if isinstance(code, str) and _CODE.fullmatch(code) else None
