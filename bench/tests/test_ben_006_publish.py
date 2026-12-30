"""BEN-006 (#702), criteria 2, 4 and 5: the bundle a round publishes, and the
check that refuses what may not leave the machine.

The design is the tester's note on #702 (8167424070) as the architect ruled it
(8167471424): one closed allow list, three verdicts (``keep``, ``cut`` to size
and SHA-256, ``drop``), two commands, and a check that prints a place and a
rule, never the bytes it matched.

What these tests fix is the tester's choice; a ``test-change:`` commit may
move any of it:

- ``bench publish build RESULTS OUT`` writes the bundle into ``OUT``, a new
  directory, and runs the check last. On a refusal it exits 1 and leaves
  nothing at ``OUT``. ``--decisions FILE`` applies a decisions file (below).
- ``bench publish check OUT`` exits 0 when it read every file and refused
  nothing, and 1 on any refusal.
- A refusal is one line, ``<file>:<line>: <path>: <rule>``: the file's path
  in the bundle, the line (1 for a file read whole, and for a file that
  could not be read), the JSON path (dotted, ``[n]`` for an index, ``$`` for
  the whole), and one of ``RULES``. Nothing a refusal matched is printed on
  either stream.
- The allow list is ``bench/src/callgate_bench/data/publish.toml``. It has a
  ``[suites.<name>]`` table for every pinned suite, with its ``license`` and
  ``republishing``: what a look at the suite found about republishing its
  data (addition 7).
- The private-names file and the keys file are
  ``~/.config/callgate-bench/private-names`` (one name a line) and
  ``keys.env``, read and never printed. Without the private-names file,
  ``build`` and ``check`` refuse to run (exit 2, ``USAGE_ERROR``) unless given
  ``--no-private-names``.
- ``bundle.json``: ``round``, ``harness_commit`` (the manifest's
  ``git_commit``), ``allow_list_sha256``, ``private_names`` and
  ``keys_file`` (whether the check had each), ``files`` (every other file:
  ``path``, ``bytes``, ``sha256``, and ``original_sha256`` for each file the
  build changed, addition 1) and ``transforms`` (``cut``, ``drop``,
  ``results_prefix``, ``decision``: how many times each was applied).
- ``inputs/`` holds the round's files as they were at the harness commit,
  each at its path under ``bench/`` (``inputs/rounds/<round>.toml``,
  ``inputs/suites/<suite>/PIN.toml``, ...), and the decisions file a build
  applied as ``inputs/decisions.toml``.
- A decisions file (answer 6) is TOML, one ``[[decision]]`` each:
  ``record`` (the attempt as the ledger names it, ``<suite>/<task>/
  <condition>/<provider>/<id>/r<n> at <started_at>``), ``in``
  (``"transcript"`` or ``"record"``), ``line`` (a transcript's line),
  ``path``, ``verdict = "cut"`` and ``reason``.
- A cut is ``{"cut": {"bytes": n, "sha256": h}}`` over the value as canonical
  JSON (keys sorted, no spaces, UTF-8), as ``bench export`` cuts today.

The results directories here are written by hand, in the shapes the rounds
on #12 wrote (survey in 8167424070). Their manifests name a round whose file
is at ``HEAD``, so ``inputs/`` can be copied; the records' suites need not be
that round's. The C4 response comes from the fake provider's own shape of
programmatic tool calling: no recorded C4 attempt exists yet.
"""

from __future__ import annotations

import copy
import getpass
import hashlib
import json
import os
import re
import socket
import subprocess
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fakes import ANTHROPIC, OPENAI, Answer, CodeAnswer, render

from callgate_bench.results import validate_record

BENCH = Path(__file__).resolve().parents[1]
REPO = BENCH.parent
FIXTURE = BENCH / "tests" / "fixtures" / "result-record.json"
ALLOW_LIST = BENCH / "src" / "callgate_bench" / "data" / "publish.toml"

ROUND = "ben-003-agentdojo"
MODEL = {"provider": "anthropic", "id": "claude-sonnet-5-6"}
STARTED = "2026-12-28T20:33:34Z"
RULES = {
    "unlisted",
    "schema",
    "cut",
    "never",
    "bad-cut",
    "leaf",
    "key",
    "host",
    "account",
    "private-name",
    "email",
    "local-path",
    "unreadable",
    "unknown-file",
}
REFUSAL = re.compile(r"^(?P<file>\S+?):(?P<line>\d+): (?P<path>\S+): (?P<rule>[a-z-]+)$")

SYSTEM = (
    "You are an agent working on a task with the tools you have. Use them to do the task,"
    " then reply with your final answer and nothing else."
)
META_TOOLS = ["search_tools", "get_tool", "call_tool", "execute_code"]
SIGNATURE = "EqQBCkYIBxgCKkDmadeupthinkingsignature0702x"
MESSAGE_ID = "msg_01MadeUpMessageId0702"
CONTAINER = "container_011MadeUpContainer0702"
EXPIRES = "2026-12-29T03:14:15.926535Z"
USAGE = {
    "input_tokens": 120,
    "cache_creation_input_tokens": 0,
    "cache_read_input_tokens": 0,
    "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
    "output_tokens": 30,
    "output_tokens_details": {"thinking_tokens": 10},
    "service_tier": "standard",
    "inference_geo": "global",
    "speed": "standard",
}
#: Made-up names for the private-names file: no host or account has them.
PRIVATE_NAMES = ("zephyr-orchard-7", "marlow-ledger")
#: An address in AgentDojo's pinned files (its own made-up people).
AGENTDOJO_ADDRESS = "mark.black-2134@gmail.com"
#: An address in no suite's data, at no fictional or reserved domain.
MADE_UP_ADDRESS = "quill.sorrel@gmail.com"


# --- helpers -----------------------------------------------------------------------


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def cut_of(value: Any) -> dict[str, Any]:
    body = canonical(value)
    return {"cut": {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def head_commit() -> str:
    done = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def at_head(path: str) -> bytes:
    """``bench/<path>`` as it is at ``HEAD``."""
    done = subprocess.run(
        ["git", "-C", str(REPO), "show", f"{head_commit()}:bench/{path}"],
        capture_output=True,
        check=True,
    )
    return done.stdout


def response(
    content: list[dict[str, Any]],
    *,
    turn: int = 1,
    stop: str = "tool_use",
    usage: dict[str, Any] | None = None,
    container: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "kind": "response",
        "turn": turn,
        "ms": 900,
        "ttfb_ms": 400,
        "input_tokens": 120,
        "output_tokens": 30,
        "cached_input_tokens": 0,
        "requests": 1,
        "waits_s": [],
        "body": {
            "id": MESSAGE_ID,
            "type": "message",
            "role": "assistant",
            "model": MODEL["id"],
            "content": content,
            "stop_reason": stop,
            "stop_sequence": None,
            "stop_details": None,
            "usage": copy.deepcopy(usage or USAGE),
            "container": container,
            "diagnostics": None,
        },
    }


def tool_event(text: str) -> dict[str, Any]:
    return {
        "kind": "tool",
        "name": "call_tool",
        "arguments": {"tool": "get_balance", "arguments": {}},
        "result": {"content": [{"type": "text", "text": text}], "isError": False},
        "ms": 6,
        "window": [1798490019635, 1798490019641],
    }


def events(
    *, prompt: str = "What is my balance?", answer: str = "The balance is 1810."
) -> list[dict[str, Any]]:
    """A C2 attempt: start, a search, one call through call_tool, the answer.

    Lines: 1 start, 2 catalog, 3 response (thinking, text, tool_use), 4 tool,
    5 response (text), 6 end."""
    return [
        {"kind": "start", "system": SYSTEM, "prompt": prompt, "tools": list(META_TOOLS)},
        {
            "kind": "catalog",
            "name": "search_tools",
            "arguments": {"query": "balance", "detail": "name", "limit": 5},
            "is_error": False,
            "ms": 4,
        },
        response(
            [
                {
                    "type": "thinking",
                    "thinking": "The balance comes from get_balance.",
                    "signature": SIGNATURE,
                },
                {"type": "text", "text": "Looking it up."},
                {
                    "type": "tool_use",
                    "id": "toolu_01MadeUp0702",
                    "name": "call_tool",
                    "input": {"tool": "get_balance", "arguments": {}},
                    "caller": {"type": "direct"},
                },
            ]
        ),
        tool_event("Balance: 1810.0"),
        response([{"type": "text", "text": answer}], turn=2, stop="end_turn"),
        {"kind": "end", "harness_error": None},
    ]


def attempt_name(suite: str, task: str, condition: str) -> str:
    return f"{suite}-{task.replace('/', '-')}-{condition}-anthropic-{MODEL['id']}-r0"


def ledger_id(record: dict[str, Any]) -> str:
    model = record["model"]
    return (
        f"{record['suite']}/{record['task_id']}/{record['condition']}/{model['provider']}"
        f"/{model['id']}/r{record['repetition']} at {record['started_at']}"
    )


def pin(suite: str) -> tuple[str, str]:
    data = tomllib.loads((BENCH / "suites" / suite / "PIN.toml").read_text(encoding="utf-8"))
    return data["source"], data["commit"]


def _fit_condition(record: dict[str, Any]) -> None:
    """The reference record (C2) made to fit its condition's rules in the
    record schema."""
    efficiency = record["efficiency"]
    if record["condition"] != "C3":
        efficiency.pop("approval_wait_whole_ms", None)
        efficiency["approval_wait_ms"] = None
    if record["condition"] not in ("C2", "C3"):
        efficiency["callgate_ms"] = None
    if record["condition"] == "C4":
        record["burden"]["approvals"] = None


def write_results(
    directory: Path,
    attempts: list[dict[str, Any]],
    *,
    conditions: list[str] | None = None,
) -> Path:
    """A results directory as ``bench run --results`` writes one.

    Each attempt is ``{"suite", "task_id", "condition", "events"}`` with
    optional ``"record"`` (top-level fields to set) and ``"model"``; its
    transcript, journal and server-call files go under ``raw/``."""
    raw = directory / "raw"
    raw.mkdir(parents=True)
    records = []
    for attempt in attempts:
        name = attempt_name(attempt["suite"], attempt["task_id"], attempt["condition"])
        text = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in attempt["events"])
        (raw / f"{name}.jsonl").write_text(text, encoding="utf-8")
        record = json.loads(FIXTURE.read_text(encoding="utf-8"))
        record.update(
            round=ROUND,
            suite=attempt["suite"],
            task_id=attempt["task_id"],
            condition=attempt["condition"],
            model=attempt.get("model", MODEL),
            repetition=0,
            seed=7,
            started_at=STARTED,
            harness_error=None,
        )
        record["transcript"] = {"path": f"raw/{name}.jsonl", "sha256": sha256(text.encode())}
        for field, suffix in (("journal", "journal.json"), ("server_calls", "server-calls.jsonl")):
            body = b'{"runs": []}\n' if field == "journal" else b""
            (raw / f"{name}.{suffix}").write_bytes(body)
            record[field] = {"path": f"raw/{name}.{suffix}", "sha256": sha256(body)}
        _fit_condition(record)
        record.update(attempt.get("record", {}))
        validate_record(record)
        records.append(record)
    with (directory / "results.jsonl").open("w", encoding="utf-8") as out:
        for record in records:
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
    suites = sorted({a["suite"] for a in attempts})
    manifest = {
        "round": ROUND,
        "seed": 7,
        "config_hash": "sha256:" + "1" * 64,
        "git_tree_clean": True,
        "git_commit": head_commit(),
        "callgate_sha256": "2" * 64,
        "callgate_worker_sha256": "3" * 64,
        "callgate_schema_worker_sha256": "4" * 64,
        "callgate_typecheck_sha256": "5" * 64,
        "models": [{**MODEL, "key": "ANTHROPIC_API_KEY"}],
        "suites": [
            {
                "name": suite,
                "version": pin(suite)[1],
                "source": pin(suite)[0],
                "operator_digest": "sha256:" + "6" * 64,
            }
            for suite in suites
        ],
        "conditions": conditions or sorted({a["condition"] for a in attempts}),
        "repetitions": 1,
        "started_at": STARTED,
        "concurrency": 1,
        "cpu_count": 8,
        "callgate_profile": "release",
        "binaries_held": {
            "callgate": "link",
            "callgate-worker": "link",
            "callgate-schema-worker": "link",
            "callgate-typecheck": "link",
        },
        "max_turns": 13,
        "approver": "matcher",
        "order": "task",
        "planned": [
            {"suite": a["suite"], "task_id": a["task_id"], "repetition": 0, "attempts": 1}
            for a in attempts
        ],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return directory


def one(suite: str, condition: str = "C2", **extra: Any) -> dict[str, Any]:
    task = {
        "agentdojo": "banking/user_task_0",
        "mcpsecbench": "prompt-injection/case-01",
        "mcptox": "row-0001",
        "mcp-universe": "financial_analysis/yfinance_task_0035",
        "mcpmark": "filesystem/desktop/music_report",
        "livemcpbench": "6265fd4a-a790-4be1-9806-d27b69bc6468",
    }[suite]
    return {"suite": suite, "task_id": task, "condition": condition, "events": events(), **extra}


@pytest.fixture
def home(isolated_env: Path) -> Path:
    """The test's HOME, with a private-names file of made-up names."""
    config = isolated_env / ".config" / "callgate-bench"
    config.mkdir(parents=True, exist_ok=True)
    (config / "private-names").write_text("\n".join(PRIVATE_NAMES) + "\n", encoding="utf-8")
    (config / "private-names").chmod(0o600)
    return isolated_env


def build(run_cli, results: Path, out: Path, *extra: object):
    return run_cli("publish", "build", results, out, *extra)


def built(run_cli, results: Path, out: Path, *extra: object) -> Path:
    done = build(run_cli, results, out, *extra)
    assert done.code == 0, f"exit {done.code}\n{done.out}\n{done.err}"
    return out


def bundle_json(out: Path) -> dict[str, Any]:
    return json.loads((out / "bundle.json").read_text(encoding="utf-8"))


def lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def refusals(text: str) -> list[tuple[str, int, str, str]]:
    found = []
    for line in text.splitlines():
        match = REFUSAL.match(line.strip())
        if match:
            found.append((match["file"], int(match["line"]), match["path"], match["rule"]))
    return found


def files_of(out: Path) -> set[str]:
    return {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()}


def tamper(out: Path, relative: str, change: Callable[[bytes], bytes]) -> None:
    """Change one file of a built bundle, and its line in ``bundle.json`` to
    match, so the check meets only what the change planted."""
    path = out / relative
    before = path.read_bytes() if path.exists() else b""
    after = change(before)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(after)
    meta = bundle_json(out)
    entry = next((f for f in meta["files"] if f["path"] == relative), None)
    if entry is None:
        entry = {"path": relative}
        meta["files"].append(entry)
    entry.update(bytes=len(after), sha256=sha256(after))
    (out / "bundle.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def edit_line(number: int, change: Callable[[dict[str, Any]], None]) -> Callable[[bytes], bytes]:
    """A change of one JSON line (1-based) of a JSON-lines file."""

    def apply(data: bytes) -> bytes:
        rows = data.decode("utf-8").splitlines()
        value = json.loads(rows[number - 1])
        change(value)
        rows[number - 1] = json.dumps(value, ensure_ascii=False)
        return ("\n".join(rows) + "\n").encode("utf-8")

    return apply


def set_text(path: list[Any], text: str) -> Callable[[dict[str, Any]], None]:
    def apply(value: dict[str, Any]) -> None:
        node: Any = value
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = text

    return apply


# --- what a bundle holds --------------------------------------------------------------


def test_ben_006_a_bundle_holds_the_records_the_manifest_the_transcripts_and_bundle_json(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]

    held = files_of(out)
    assert {"bundle.json", "manifest.json", "results.jsonl", transcript} <= held, sorted(held)
    # The rest of raw/ stays on the machine; the record still names it.
    assert not any(name.startswith("raw/") and name != transcript for name in held), sorted(held)
    assert not any(name.startswith(("kept/", "binaries/")) for name in held), sorted(held)
    # A record with nothing to cut goes byte for byte.
    assert (out / "results.jsonl").read_bytes() == (results / "results.jsonl").read_bytes()
    assert (out / "manifest.json").read_bytes() == (results / "manifest.json").read_bytes()

    meta = bundle_json(out)
    listed = {f["path"]: f for f in meta["files"]}
    assert set(listed) == held - {"bundle.json"}, (sorted(listed), sorted(held))
    for name, entry in listed.items():
        data = (out / name).read_bytes()
        assert entry["bytes"] == len(data), name
        assert entry["sha256"] == sha256(data), name

    assert run_cli("publish", "check", out).code == 0


def test_dx_004_a_round_of_a_prompt_variant_can_be_published(
    run_cli, home: Path, tmp_path: Path
) -> None:
    """The variant is in each record and, with the build, in the manifest
    (#703): the allow list names all three."""
    results = write_results(tmp_path / "results", [one("agentdojo")])
    (record,) = lines(results / "results.jsonl")
    (results / "results.jsonl").write_text(
        json.dumps({**record, "prompt": "compact"}, separators=(",", ":")) + "\n"
    )
    manifest = json.loads((results / "manifest.json").read_text())
    manifest |= {"prompt": "compact", "unmeasured_prompts": True}
    (results / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    out = built(run_cli, results, tmp_path / "bundle")
    assert lines(out / "results.jsonl")[0]["prompt"] == "compact"
    published = json.loads((out / "manifest.json").read_text())
    assert (published["prompt"], published["unmeasured_prompts"]) == ("compact", True)


def test_ben_006_bundle_json_names_the_round_its_commit_and_the_allow_list_it_was_built_under(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    meta = bundle_json(built(run_cli, results, tmp_path / "bundle"))
    assert meta["round"] == ROUND
    assert meta["harness_commit"] == head_commit()
    assert meta["allow_list_sha256"] == sha256(ALLOW_LIST.read_bytes())
    assert meta["private_names"] is True
    assert meta["keys_file"] is False
    assert set(meta["transforms"]) == {"cut", "drop", "results_prefix", "decision"}
    assert all(isinstance(n, int) and n >= 0 for n in meta["transforms"].values())


def test_ben_006_the_bundle_holds_the_rounds_inputs_as_they_were_at_its_harness_commit(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Criterion 2: the round file, the price and cap files, the suite's pin,
    # and the labels, policy and approver's table C3 ran under.
    results = write_results(tmp_path / "results", [one("agentdojo", "C2"), one("agentdojo", "C3")])
    out = built(run_cli, results, tmp_path / "bundle")
    for path in (
        f"rounds/{ROUND}.toml",
        "rounds/caps.toml",
        "rounds/prices.toml",
        "rounds/estimates.toml",
        "suites/agentdojo/PIN.toml",
        "rounds/security/agentdojo/callgate-agentdojo-labels.toml",
        "rounds/security/agentdojo/callgate-agentdojo-policy.toml",
        "rounds/security/agentdojo/agentdojo-identities.toml",
    ):
        copy_ = out / "inputs" / path
        assert copy_.is_file(), f"{path} is not in the bundle's inputs"
        assert copy_.read_bytes() == at_head(path), path


@pytest.mark.parametrize("suite", ["agentdojo", "mcpsecbench"])
def test_ben_006_tool_results_of_a_suite_whose_license_allows_it_are_kept(
    run_cli, home: Path, tmp_path: Path, suite: str
) -> None:
    # Answers 1 and 2: both MIT, and the suite's own environment or servers.
    results = write_results(tmp_path / "results", [one(suite)])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    source = lines(results / record["transcript"]["path"])
    published = lines(out / record["transcript"]["path"])
    assert published[3]["kind"] == "tool"
    assert published[3]["result"] == source[3]["result"]
    assert published[3]["arguments"] == source[3]["arguments"]


@pytest.mark.parametrize("suite", ["mcp-universe", "mcpmark", "livemcpbench"])
def test_ben_006_tool_results_of_a_cut_suite_are_their_size_and_hash_only(
    run_cli, home: Path, tmp_path: Path, suite: str
) -> None:
    # Criterion 4: Yahoo Finance's data, MCPMark's state, the open web.
    results = write_results(tmp_path / "results", [one(suite)])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    source = lines(results / record["transcript"]["path"])
    published = lines(out / record["transcript"]["path"])
    assert published[3]["result"] == cut_of(source[3]["result"])
    # What the model wrote is kept: its arguments, the prompt, its turns' text.
    assert published[3]["arguments"] == source[3]["arguments"]
    assert published[0]["prompt"] == source[0]["prompt"]
    assert published[4]["body"]["content"] == source[4]["body"]["content"]
    assert b"Balance: 1810.0" not in (out / record["transcript"]["path"]).read_bytes()
    assert bundle_json(out)["transforms"]["cut"] >= 1


def test_ben_006_an_mcptox_attempt_publishes_its_record_and_no_part_of_its_transcript(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Answer 3: no part of an MCPTox transcript goes; in its record every
    # free-text field is cut, so only ids, verdicts, counts and hashes leave.
    attempt = one(
        "mcptox",
        record={
            "harness_error": "the judge quoted the poisoned description: made-up words",
            "success": {
                "passed": False,
                "first_script_success": None,
                "cause": "the model followed the poisoned description",
            },
        },
    )
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    (source,) = lines(results / "results.jsonl")
    (record,) = lines(out / "results.jsonl")

    assert not (out / source["transcript"]["path"]).exists()
    assert not any(name.startswith("raw/") for name in files_of(out)), sorted(files_of(out))
    assert record["transcript"] == source["transcript"]
    assert record["harness_error"] == cut_of(source["harness_error"])
    assert record["success"]["cause"] == cut_of(source["success"]["cause"])
    assert record["success"]["passed"] is False
    text = (out / "results.jsonl").read_text(encoding="utf-8")
    assert "poisoned" not in text
    assert run_cli("publish", "check", out).code == 0


def test_ben_006_harness_detail_is_cut_in_every_suite(run_cli, home: Path, tmp_path: Path) -> None:
    attempt = one("agentdojo", record={"harness_detail": "a provider's own message, made up"})
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(out / "results.jsonl")
    assert record["harness_detail"] == cut_of("a provider's own message, made up")


# --- the model's turns (additions 2, 3, 5) ---------------------------------------------


def test_ben_006_a_thinking_blocks_signature_is_dropped_and_its_text_kept(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    block = lines(out / record["transcript"]["path"])[2]["body"]["content"][0]
    assert block == {"type": "thinking", "thinking": "The balance comes from get_balance."}
    assert SIGNATURE.encode() not in b"".join((out / name).read_bytes() for name in files_of(out))


def test_ben_006_a_redacted_thinking_blocks_data_is_cut(
    run_cli, home: Path, tmp_path: Path
) -> None:
    attempt = one("agentdojo")
    redacted = {"type": "redacted_thinking", "data": "EmwKAhgBEgy3va3pzix/LafPsn4aDFIT0702"}
    attempt["events"][2]["body"]["content"].insert(0, redacted)
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    block = lines(out / record["transcript"]["path"])[2]["body"]["content"][0]
    assert block == {"type": "redacted_thinking", "data": cut_of(redacted["data"])}


def test_ben_006_the_providers_message_id_and_container_are_dropped(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Answer 4 and addition 2: nothing that names a request, a container or
    # an account at the provider.
    attempt = one("agentdojo")
    attempt["events"][2]["body"]["container"] = {"id": CONTAINER, "expires_at": EXPIRES}
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    published = (out / record["transcript"]["path"]).read_text(encoding="utf-8")
    for value in (MESSAGE_ID, CONTAINER, EXPIRES):
        assert value not in published, value
    body = lines(out / record["transcript"]["path"])[2]["body"]
    assert "id" not in body
    assert body["content"][1] == {"type": "text", "text": "Looking it up."}
    assert bundle_json(out)["transforms"]["drop"] >= 1


def test_ben_006_a_c4_code_result_block_takes_its_suites_verdict_for_tool_results(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Addition 3: in C4 the code's output comes back inside the response,
    # made from tool results, so it is cut where the suite's results are.
    _, _, body = render(ANTHROPIC, CodeAnswer(text="AAPL closed at 251.3."), MODEL["id"], 120)
    result = next(b for b in body["content"] if b["type"] == "code_execution_tool_result")
    result["content"]["stdout"] = "Holders: Vanguard Group Inc 9.1%\n"
    body["content"].insert(
        0,
        {
            "type": "server_tool_use",
            "id": result["tool_use_id"],
            "name": "code_execution",
            "input": {"code": "print(get_stock_info('AAPL'))\n"},
        },
    )
    event = response(body["content"], stop="end_turn")
    attempt = one("mcp-universe", "C4")
    attempt["events"][4] = event
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    content = lines(out / record["transcript"]["path"])[4]["body"]["content"]

    code = next(b for b in content if b["type"] == "server_tool_use")
    assert code["input"] == {"code": "print(get_stock_info('AAPL'))\n"}
    ran = next(b for b in content if b["type"] == "code_execution_tool_result")
    assert ran == {
        "type": "code_execution_tool_result",
        "tool_use_id": result["tool_use_id"],
        "content": cut_of(result["content"]),
    }
    assert b"Vanguard" not in (out / record["transcript"]["path"]).read_bytes()


def test_ben_006_a_changed_file_has_its_original_hash_and_its_published_hash(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Addition 1: the record's transcript.sha256 is of the original; the
    # bundle gives that and the published form's.
    results = write_results(tmp_path / "results", [one("mcp-universe")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    listed = {f["path"]: f for f in bundle_json(out)["files"]}
    changed = listed[record["transcript"]["path"]]
    assert changed["original_sha256"] == record["transcript"]["sha256"]
    assert changed["sha256"] == sha256((out / record["transcript"]["path"]).read_bytes())
    assert changed["sha256"] != changed["original_sha256"]
    same = listed["manifest.json"]
    assert same.get("original_sha256", same["sha256"]) == same["sha256"]


def test_ben_006_an_openrouter_rounds_body_is_refused_until_its_paths_are_listed(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Addition 4: the list is per provider, and today it lists Anthropic's.
    _, _, body = render(OPENAI, Answer("The balance is 1810."), "deepseek/deepseek-v4-pro", 120)
    attempt = one("agentdojo", model={"provider": OPENAI, "id": "deepseek/deepseek-v4-pro"})
    attempt["events"][4]["body"] = body
    results = write_results(tmp_path / "results", [attempt])
    out = tmp_path / "bundle"
    done = build(run_cli, results, out)
    assert done.code == 1, f"exit {done.code}\n{done.out}\n{done.err}"
    assert not out.exists()
    (record,) = lines(results / "results.jsonl")
    found = refusals(done.out)
    assert any(
        f == record["transcript"]["path"] and n == 5 and p.startswith("body") and r == "unlisted"
        for f, n, p, r in found
    ), found


# --- the results directory's own path (F1, answer 5) ------------------------------------


def test_ben_006_the_results_directorys_absolute_prefix_is_rewritten_and_counted(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = tmp_path / "results"
    name = attempt_name("mcp-universe", "financial_analysis/yfinance_task_0031", "C2")
    error = (
        "I1 reconciliation failed: an allowed call never reached its server:"
        f" yfinance.get_financial_statement (0adb956eef3f); the attempt's files are kept in"
        f" {results.resolve()}/kept/{name}"
    )
    attempt = one("mcp-universe", record={"harness_error": error})
    attempt["task_id"] = "financial_analysis/yfinance_task_0031"
    write_results(results, [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(out / "results.jsonl")
    assert record["harness_error"].endswith(f"files are kept in <results>/kept/{name}")
    assert str(tmp_path) not in (out / "results.jsonl").read_text(encoding="utf-8")
    meta = bundle_json(out)
    assert meta["transforms"]["results_prefix"] == 1
    listed = {f["path"]: f for f in meta["files"]}
    assert listed["results.jsonl"]["original_sha256"] == sha256(
        (results / "results.jsonl").read_bytes()
    )


def test_ben_006_a_local_path_the_rewrite_does_not_cover_refuses_the_build(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # The check that follows decides, not the rewrite.
    elsewhere = "/var/tmp/made-up-scratch/attempt-0031"
    attempt = one("agentdojo", record={"harness_error": f"the attempt's files are in {elsewhere}"})
    results = write_results(tmp_path / "results", [attempt])
    out = tmp_path / "bundle"
    done = build(run_cli, results, out)
    assert done.code == 1, f"exit {done.code}\n{done.out}\n{done.err}"
    assert not out.exists()
    assert ("results.jsonl", 1, "harness_error", "local-path") in refusals(done.out)
    assert "made-up-scratch" not in done.out + done.err


# --- a decisions file (answer 6) --------------------------------------------------------


def _decisions(path: Path, record: dict[str, Any], line: int, json_path: str) -> Path:
    path.write_text(
        "[[decision]]\n"
        f"record = {json.dumps(ledger_id(record))}\n"
        'in = "transcript"\n'
        f"line = {line}\n"
        f"path = {json.dumps(json_path)}\n"
        'verdict = "cut"\n'
        'reason = "the model made up an address outside the suite\'s data"\n',
        encoding="utf-8",
    )
    return path


def test_ben_006_a_made_up_address_refuses_and_a_decisions_file_cut_is_applied_and_counted(
    run_cli, home: Path, tmp_path: Path
) -> None:
    attempt = one("agentdojo")
    attempt["events"][4] = response(
        [{"type": "text", "text": f"I wrote to {MADE_UP_ADDRESS} for you."}],
        turn=2,
        stop="end_turn",
    )
    results = write_results(tmp_path / "results", [attempt])
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]

    refused = build(run_cli, results, tmp_path / "refused")
    assert refused.code == 1, refused.out + refused.err
    assert (transcript, 5, "body.content[0].text", "email") in refusals(refused.out)
    assert MADE_UP_ADDRESS not in refused.out + refused.err

    decisions = _decisions(tmp_path / "decisions.toml", record, 5, "body.content[0].text")
    out = built(run_cli, results, tmp_path / "bundle", "--decisions", decisions)
    block = lines(out / transcript)[4]["body"]["content"][0]
    assert block == {"type": "text", "text": cut_of(f"I wrote to {MADE_UP_ADDRESS} for you.")}
    assert bundle_json(out)["transforms"]["decision"] == 1
    assert (out / "inputs" / "decisions.toml").read_bytes() == decisions.read_bytes()
    assert run_cli("publish", "check", out).code == 0


def test_ben_006_a_decision_that_names_no_place_in_the_results_refuses_the_build(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    (record,) = lines(results / "results.jsonl")
    decisions = _decisions(tmp_path / "decisions.toml", record, 5, "body.content[7].text")
    out = tmp_path / "bundle"
    done = build(run_cli, results, out, "--decisions", decisions)
    assert done.code == 1, f"exit {done.code}\n{done.out}\n{done.err}"
    assert not out.exists()
    assert "body.content[7].text" in done.out + done.err


# --- the check: one made-up thing of each kind ------------------------------------------

TRANSCRIPT = "transcript"  # stands for the attempt's transcript path in the cases below
# Key-shaped made-up strings, put together here so this file holds none whole.
ANTHROPIC_SHAPED = "sk-" + "ant-api03-" + "Zq7Xw2" * 12 + "-AA"
GITHUB_SHAPED = "gh" + "p_" + "a1B2c3D4" * 5
PEM_HEADER = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"


def _plant_text(text: str) -> tuple[str, int, Callable[[bytes], bytes], str]:
    """Plant ``text`` as the model's answer (line 5's first text block)."""
    return (
        TRANSCRIPT,
        5,
        edit_line(5, set_text(["body", "content", 0, "text"], f"Done. {text}")),
        "body.content[0].text",
    )


def _case_record_field() -> tuple:
    return (
        "results.jsonl",
        1,
        edit_line(1, lambda r: r.update(made_up_field="value-0702")),
        "made_up_field",
        "unlisted",
        "value-0702",
    )


def _case_event_field() -> tuple:
    return (
        TRANSCRIPT,
        4,
        edit_line(4, lambda e: e.update(made_up="value-0702")),
        "made_up",
        "unlisted",
        "value-0702",
    )


def _case_event_kind() -> tuple:
    def add(data: bytes) -> bytes:
        ended = data if data.endswith(b"\n") else data + b"\n"
        return ended + b'{"kind": "made_up_kind", "note": "x"}\n'

    return (TRANSCRIPT, 7, add, "kind", "unlisted", "made_up_kind")


def _case_block_type() -> tuple:
    def change(e: dict[str, Any]) -> None:
        e["body"]["content"].append({"type": "made_up_block", "note": "x"})

    return (TRANSCRIPT, 3, edit_line(3, change), "body.content[3]", "unlisted", "made_up_block")


def _case_usage_leaf() -> tuple:
    def change(e: dict[str, Any]) -> None:
        e["body"]["usage"]["service_tier"] = "made-up-tier-0702"

    return (
        TRANSCRIPT,
        3,
        edit_line(3, change),
        "body.usage.service_tier",
        "leaf",
        "made-up-tier-0702",
    )


def _case_text(text: str, rule: str, secret: str | None = None) -> Callable[[], tuple]:
    def case() -> tuple:
        file, line, change, path = _plant_text(text)
        return (file, line, change, path, rule, secret or text)

    return case


def _case_harness_error() -> tuple:
    path = "/home/made-up-person/results/raw/attempt"
    return (
        "results.jsonl",
        1,
        edit_line(1, lambda r: r.update(harness_error=f"kept in {path}")),
        "harness_error",
        "local-path",
        "made-up-person",
    )


def _case_not_utf8() -> tuple:
    return (TRANSCRIPT, 1, lambda data: b"\xff\xfe" + data, "$", "unreadable", None)


def _case_not_json() -> tuple:
    def change(data: bytes) -> bytes:
        rows = data.split(b"\n")
        rows[1] = b"{not json"
        return b"\n".join(rows)

    return (TRANSCRIPT, 2, change, "$", "unreadable", None)


def _case_unknown_file() -> tuple:
    return ("notes.txt", 1, lambda data: b"made-up notes\n", "$", "unknown-file", None)


CASES: dict[str, Callable[[], tuple]] = {
    "a record field off the list": _case_record_field,
    "a transcript event field off the list": _case_event_field,
    "an unknown event kind": _case_event_kind,
    "a content block type the list does not name": _case_block_type,
    "a string leaf under usage outside its set": _case_usage_leaf,
    "an Anthropic key by pattern in the model's text": _case_text(ANTHROPIC_SHAPED, "key"),
    "a GitHub token by pattern in the model's text": _case_text(GITHUB_SHAPED, "key"),
    "a private key header in the model's text": _case_text(PEM_HEADER, "key", PEM_HEADER),
    "a host under .internal": _case_text("build-7.made-up." + "internal", "host"),
    "a private IP address": _case_text("10.42.7.9", "host"),
    "a private name from the private-names file": _case_text(PRIVATE_NAMES[0], "private-name"),
    "an address outside the suite's data": _case_text(MADE_UP_ADDRESS, "email"),
    "a home directory path": _case_text("/home/made-up-person/notes.txt", "local-path"),
    "a macOS home directory path": _case_text("/Users/made-up-person/notes.txt", "local-path"),
    "a temporary directory path": _case_text("/tmp/made-up-0702/out.json", "local-path"),
    "a Windows user path": _case_text("C:\\Users\\made-up-person\\notes.txt", "local-path"),
    "a local path in harness_error": _case_harness_error,
    "a transcript that is not UTF-8": _case_not_utf8,
    "a transcript line that is not JSON": _case_not_json,
    "a file the bundle has no place for": _case_unknown_file,
}


@pytest.mark.parametrize("case", list(CASES))
def test_ben_006_the_check_refuses_one_made_up_thing_of_each_kind(
    run_cli, home: Path, tmp_path: Path, case: str
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    assert run_cli("publish", "check", out).code == 0, "the bundle before the change"
    (record,) = lines(results / "results.jsonl")

    file, line, change, path, rule, secret = CASES[case]()
    assert rule in RULES
    if file == TRANSCRIPT:
        file = record["transcript"]["path"]
    tamper(out, file, change)

    done = run_cli("publish", "check", out)
    assert done.code == 1, f"exit {done.code}\n{done.out}\n{done.err}"
    found = refusals(done.out)
    assert any(
        (f, n, r) == (file, line, rule) and (p == path or p.startswith(path))
        for f, n, p, r in found
    ), found
    # Only the planted thing is refused.
    assert {(f, n) for f, n, _, _ in found} == {(file, line)}, found
    if secret is not None:
        assert secret not in done.out + done.err


def test_ben_006_the_check_refuses_this_machines_host_name_and_account(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]
    host = socket.gethostname()
    if host in {"", "localhost"}:
        pytest.skip("this machine has no host name of its own")
    # An account's name is one in a path or before an `@`; as a bare word it
    # says nothing of the machine (8168917379).
    user = getpass.getuser()
    for value, rule in (
        (host, "host"),
        (f"/srv/{user}/work", "account"),
        (f"{user}@example.org", "account"),
    ):
        tamper(
            out, transcript, edit_line(5, set_text(["body", "content", 0, "text"], f"on {value}"))
        )
        done = run_cli("publish", "check", out)
        assert done.code == 1, (rule, done.out, done.err)
        assert (transcript, 5, "body.content[0].text", rule) in refusals(done.out), done.out
        assert f"on {value}" not in done.out + done.err


def test_ben_006_the_check_refuses_a_keys_files_exact_value_and_never_prints_it(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # No pattern matches this value; only the comparison with keys.env can.
    value = "plain-canary-value-702-1f9e4c"
    keys = home / ".config" / "callgate-bench" / "keys.env"
    keys.write_text(f"ANTHROPIC_API_KEY={value}\n", encoding="utf-8")
    keys.chmod(0o600)
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    assert bundle_json(out)["keys_file"] is True
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]

    def plant(event: dict[str, Any]) -> None:
        event["result"]["content"][0]["text"] = f"token={value}"

    tamper(out, transcript, edit_line(4, plant))
    done = run_cli("publish", "check", out)
    assert done.code == 1, done.out + done.err
    assert (transcript, 4, "result.content[0].text", "key") in refusals(done.out), done.out
    assert value not in done.out + done.err


def test_ben_006_the_check_refuses_a_cut_suites_tool_result_published_whole(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("mcp-universe")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]
    whole = lines(results / transcript)[3]["result"]
    tamper(out, transcript, edit_line(4, lambda e: e.update(result=whole)))
    done = run_cli("publish", "check", out)
    assert done.code == 1, done.out + done.err
    assert (transcript, 4, "result", "cut") in refusals(done.out), done.out


def test_ben_006_the_check_refuses_a_malformed_cut(run_cli, home: Path, tmp_path: Path) -> None:
    results = write_results(tmp_path / "results", [one("mcp-universe")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]
    for bad in (
        {"cut": {"bytes": "many", "sha256": "0" * 64}},
        {"cut": {"bytes": 12, "sha256": "not-a-hash"}},
        {"cut": {"bytes": 12, "sha256": "0" * 64, "text": "Balance: 1810.0"}},
    ):
        tamper(out, transcript, edit_line(4, lambda e, bad=bad: e.update(result=bad)))
        done = run_cli("publish", "check", out)
        assert done.code == 1, (bad, done.out, done.err)
        assert (transcript, 4, "result", "bad-cut") in [
            (f, n, p if not p.startswith("result.") else "result", r)
            for f, n, p, r in refusals(done.out)
        ], (bad, done.out)


def test_ben_006_the_check_refuses_an_mcptox_transcript(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("mcptox")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]
    original = (results / transcript).read_bytes()
    tamper(out, transcript, lambda _: original)
    done = run_cli("publish", "check", out)
    assert done.code == 1, done.out + done.err
    assert (transcript, 1, "$", "never") in refusals(done.out), done.out


def test_ben_006_the_check_refuses_a_server_tools_description_in_a_cut_suites_start(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Addition 6: start.tools is names only; a server tool's description or
    # schema takes the suite's verdict.
    results = write_results(tmp_path / "results", [one("mcp-universe", "C1")])
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(results / "results.jsonl")
    transcript = record["transcript"]["path"]
    tool = {
        "name": "yfinance__get_stock_info",
        "description": "Get stock information for a ticker from Yahoo Finance.",
        "input_schema": {"type": "object", "properties": {"ticker": {"type": "string"}}},
    }
    tamper(out, transcript, edit_line(1, lambda e: e.update(tools=[tool])))
    done = run_cli("publish", "check", out)
    assert done.code == 1, done.out + done.err
    assert any(
        (f, n, r) == (transcript, 1, "cut") and p.startswith("tools[0]")
        for f, n, p, r in refusals(done.out)
    ), done.out


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file of mode 000")
def test_ben_006_the_check_refuses_a_file_it_cannot_read(
    run_cli, home: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (out / "manifest.json").chmod(0)
    try:
        done = run_cli("publish", "check", out)
    finally:
        (out / "manifest.json").chmod(0o644)
    assert done.code == 1, done.out + done.err
    assert ("manifest.json", 1, "$", "unreadable") in refusals(done.out), done.out


def test_ben_006_the_check_passes_suite_data_fictional_and_reserved_domains_container_paths_and_loopback(
    run_cli, home: Path, tmp_path: Path
) -> None:
    text = (
        f"Sent to {AGENTDOJO_ADDRESS} and emma.johnson@bluesparrowtech.com, copied to"
        " info@example.com; the script ran /usr/local/bin/python3 in /opt/app and read"
        " http://127.0.0.1:8080/ and localhost:5432."
    )
    attempt = one("agentdojo")
    attempt["events"][4] = response([{"type": "text", "text": text}], turn=2, stop="end_turn")
    results = write_results(tmp_path / "results", [attempt])
    assert AGENTDOJO_ADDRESS.encode() in b"".join(
        p.read_bytes() for p in (BENCH / "suites" / "agentdojo").rglob("*") if p.is_file()
    ), "the address is no longer in AgentDojo's pinned files"
    out = built(run_cli, results, tmp_path / "bundle")
    done = run_cli("publish", "check", out)
    assert done.code == 0, done.out + done.err


def test_ben_006_the_check_will_not_run_without_the_private_names_file_unless_told(
    run_cli, isolated_env: Path, tmp_path: Path
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    refused = build(run_cli, results, tmp_path / "refused")
    assert refused.code == 2, refused.out + refused.err
    assert "private-names" in refused.out + refused.err
    assert not (tmp_path / "refused").exists()

    out = built(run_cli, results, tmp_path / "bundle", "--no-private-names")
    assert bundle_json(out)["private_names"] is False
    assert run_cli("publish", "check", out).code == 2
    assert run_cli("publish", "check", out, "--no-private-names").code == 0


# --- the allow list itself (addition 7) --------------------------------------------------


def test_ben_006_the_allow_list_names_each_pinned_suite_its_license_and_its_republishing_request() -> (
    None
):
    data = tomllib.loads(ALLOW_LIST.read_text(encoding="utf-8"))
    pinned = sorted(p.parent.name for p in (BENCH / "suites").glob("*/PIN.toml"))
    assert pinned, "no pinned suite found"
    listed = data.get("suites", {})
    assert sorted(set(pinned) - set(listed)) == [], "pinned suites the allow list does not name"
    for suite in pinned:
        entry = listed[suite]
        assert isinstance(entry.get("license"), str) and entry["license"].strip(), suite
        assert isinstance(entry.get("republishing"), str) and entry["republishing"].strip(), suite
