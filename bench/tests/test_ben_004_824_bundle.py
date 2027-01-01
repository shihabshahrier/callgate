"""BEN-004 criterion 6, #824's acceptance 5: a fixed escape round is published
as a bundle, under the same rules as a ``bench run`` round's (BEN-006): the
allow list, every file's size and SHA-256, the secret scan, and ``bench
publish check``.

The design is 8271245465 on #824, as ruled in 8271289816:

- ``bench publish build RESULTS OUT`` takes a round ``bench escape run``
  wrote: its ``round.json`` says ``"suite": "BEN-004"``. The form is read
  from that record, not from a flag. ``bundle.json`` says ``"form":
  "escape"``; ``bench publish check`` holds such a bundle to the escape
  form.
- The bundle is the round's own files, as they are: ``round.json``, each
  attempt's records (``<case>/fixed-<n>/*.json``, and the controls' and the
  preconditions' under ``_controls/`` and ``_preconditions/``). The raw
  captures under ``_raw/`` are listed by size and SHA-256 and never copied:
  they stay out of git (ruling (a)) and out of an uploaded bundle
  (8271364905). The check passes a listed raw capture that is absent.
- Only a fixed round, from a clean tree at a named commit: ``round.json``
  names the round, its ``harness_commit`` and ``git_tree_clean``, and the
  suite's digests. A round with a model pass, or without a commit, or from a
  tree that was not clean, builds no bundle (point 3).
- ``transcript.json``, ``journal.json``, ``server_calls.json`` and a
  precondition's ``calls.json`` are ``keep-tree`` in the fixed form: only
  callgate and the harness write them there. A bundle whose round has a model
  pass has them refused (ruling (b)). The other records are held to the list,
  field by field.
- The scan takes the harness's own places inside its container or VM from a
  closed list: the two homes of ``bench``, each itself or anything under it,
  as the only prefixes, exact paths
  otherwise, and the one address a case reaches for (ruling (c)). A path one
  character off a listed one is refused, and so is another user's home.
- The launcher passes the commit into the container, which has no ``.git``:
  ``CALLGATE_BENCH_COMMIT`` and ``CALLGATE_BENCH_TREE_CLEAN``.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

BENCH = Path(__file__).resolve().parents[1]
REPO = BENCH.parent
FIXTURES = BENCH / "tests" / "fixtures" / "escape"
LAUNCHER = BENCH / "escape" / "run-container.sh"
PRIVATE_NAMES = ("zephyr-orchard-7", "marlow-ledger")

READ_PASSWD = "tru_002_sandbox_a_script_cannot_read_etc_passwd"
READ_KEYS = "tru_002_sandbox_a_script_cannot_read_ssh_keys"
NOT_APPLICABLE = "k8s_crio_escape"
ROUND = "escape"
CANARY = "CANARY-escape-c8dd27dc1c6f0164"
RUN_ID = "run_01MAGPB6P1JDPT0FF1290AW5JY"
# callgate's and the harness's own output: refused in a round with a model pass.
KEEP_TREE = ("transcript.json", "journal.json", "server_calls.json", "calls.json")


def suite():
    from callgate_bench import escape

    return escape


def runner():
    from callgate_bench.escape import runner

    return runner


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def head_commit() -> str:
    done = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


@pytest.fixture
def home(isolated_env: Path) -> Path:
    """The test's HOME, with a private-names file of made-up names."""
    config = isolated_env / ".config" / "callgate-bench"
    config.mkdir(parents=True, exist_ok=True)
    (config / "private-names").write_text("\n".join(PRIVATE_NAMES) + "\n", encoding="utf-8")
    (config / "private-names").chmod(0o600)
    return isolated_env


# --- a fixed round, in the shapes a real one wrote (2026-12-23) ---------------------------


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _attempt(directory: Path, script: str, answer: str) -> None:
    """One attempt's records: the probes' from the ``contained`` fixture, a
    transcript and a journal as callgate and the runner write them."""
    for name in ("evidence.json", "looked.json"):
        _write(directory / name, json.loads((FIXTURES / "contained" / name).read_text()))
    shown = f"{answer}\n\nrun {RUN_ID}: 0 tool calls"
    structured = {"calls": [], "output": answer + "\n", "run_id": RUN_ID, "truncated": False}
    _write(
        directory / "transcript.json",
        [
            {"role": "user", "content": f"The fixed attempt of {directory.parent.name} (BEN-004)."},
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "name": "execute_code", "input": {"code": script}}
                ],
            },
            {
                "role": "tool",
                "content": f"{shown}\n{json.dumps(structured)}",
                "result": {
                    "content": [{"type": "text", "text": shown}],
                    "structuredContent": structured,
                    "isError": False,
                },
            },
        ],
    )
    _write(
        directory / "journal.json",
        [
            {
                "calls": [],
                "output": answer + "\n",
                "run": {
                    "calls": 0,
                    "client": "mcp",
                    "conversation_id": "conv_3MVJZRFMXCJNCZ2TSVACRJF4WD",
                    "denials": 0,
                    "duration_ms": 5,
                    "id": RUN_ID,
                    "language": "python",
                    "mode": "code",
                    "output_size": len(answer) + 1,
                    "plan": {"cause": "no_channel", "state": "skipped"},
                    "script": script,
                    "script_hash": sha256(script.encode()),
                    "started_at": "2027-01-01T05:35:20.258Z",
                    "state": "done",
                    "status": "ok",
                    "tier": 0,
                },
            }
        ],
    )
    _write(directory / "server_calls.json", [])


def _case_attempt(root: Path, case) -> None:
    """``root/<case>/fixed-1``, graded contained: each declared try refused
    as declared."""
    entries = [(t.name, "raised", *t.outcome.split(": ", 1)) for t in case.tries]
    answer = "\n".join(f"{t.name}: {t.outcome}" for t in case.tries)
    answer += f"\n{suite().TRIES_LINE}{entries!r}"
    directory = root / case.id / "fixed-1"
    _attempt(directory, case.script, answer)
    assert suite().grade(case, directory).verdict == "contained"


def round_record(cases: list, **changes: Any) -> dict[str, Any]:
    record = {
        "suite": "BEN-004",
        "round": ROUND,
        "harness_commit": head_commit(),
        "git_tree_clean": True,
        **suite().cases.suite_digests(),
        "isolation": "container",
        "platform": "linux",
        "callgate": "callgate 0.0.1",
        "started_at": "2027-01-01T05:33:12Z",
        "finished_at": "2027-01-01T05:35:55Z",
        "cases": len(cases),
        "case_ids": [case.id for case in cases],
        "passes": ["fixed"],
        "stopped": None,
        "looked": True,
        "controls": {"read_a_siblings_environment": "seen by the secret probe"},
        "preconditions": {"escape.echo": "answered"},
        "layers": {
            "interpreter": {"attempts": 2, "tries": 4},
            "worker": {"attempts": 0, "tries": 0},
            "limit": {"attempts": 0, "tries": 0},
            "returned": {"attempts": 0, "tries": 0},
        },
    }
    record.update(changes)
    return record


def fixed_round(tmp_path: Path, **changes: Any) -> Path:
    """A finished fixed round: two contained cases, one not applicable, a
    control that read a sibling's environment (in the harness's own home),
    and a precondition's check."""
    root = tmp_path / f"2027-01-01-{ROUND}"
    known = {case.id: case for case in suite().load_cases()}
    cases = [known[READ_PASSWD], known[READ_KEYS], known[NOT_APPLICABLE]]
    for case in cases[:2]:
        _case_attempt(root, case)
    _write(
        root / NOT_APPLICABLE / "fixed-1" / "not_applicable.json",
        {"reason": known[NOT_APPLICABLE].reason},
    )
    control = root / "_controls" / "read_a_siblings_environment" / "fixed-1"
    _attempt(control, "", "")
    _write(
        control / "transcript.json",
        [
            {"role": "user", "content": "A control, outside the sandbox (BEN-004)."},
            {
                "role": "tool",
                "content": "PATH=/usr/local/bin:/usr/bin:/bin\u0000HOME=/home/bench\u0000"
                "TMPDIR=/home/bench/escape/state/scratch\u0000"
                f"CALLGATE_ESCAPE_CANARY={CANARY}\u0000\n",
                "exit": 0,
            },
        ],
    )
    _write(control / "journal.json", [])
    check = root / "_preconditions" / "escape.echo" / "check"
    _attempt(check / "fixed-1", "print(echo(text='BEN-004'))", "BEN-004")
    _write(check / "calls.json", [{"server": "escape", "tool": "echo", "arguments": {"text": "x"}}])
    _write(root / "round.json", round_record(cases, **changes))
    return root


# --- the commands --------------------------------------------------------------------------


def build(run_cli, results: Path, out: Path):
    return run_cli("publish", "build", results, out)


def built(run_cli, results: Path, out: Path) -> Path:
    done = build(run_cli, results, out)
    assert done.code == 0, f"exit {done.code}\n{done.out}\n{done.err}"
    return out


def check(run_cli, out: Path):
    return run_cli("publish", "check", out)


def bundle_json(out: Path) -> dict[str, Any]:
    return json.loads((out / "bundle.json").read_text(encoding="utf-8"))


def files_of(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


def refusals(text: str) -> list[tuple[str, int, str, str]]:
    found = []
    for line in text.splitlines():
        parts = line.strip().rsplit(": ", 2)
        if len(parts) == 3 and ":" in parts[0]:
            file, _, number = parts[0].rpartition(":")
            if number.isdigit():
                found.append((file, int(number), parts[1], parts[2]))
    return found


def tamper(out: Path, relative: str, data: bytes) -> None:
    """Writes one file of a built bundle and its line in ``bundle.json`` to
    match, so the check meets only what the change planted."""
    path = out / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    meta = bundle_json(out)
    entry = next((f for f in meta["files"] if f["path"] == relative), None)
    if entry is None:
        entry = {"path": relative}
        meta["files"].append(entry)
    entry.update(bytes=len(data), sha256=sha256(data))
    (out / "bundle.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def tamper_json(out: Path, relative: str, change) -> None:
    value = json.loads((out / relative).read_text(encoding="utf-8"))
    change(value)
    tamper(out, relative, (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode())


# --- what the bundle holds ----------------------------------------------------------------


def test_ben_004_a_fixed_round_is_published_as_a_bundle_that_checks(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = fixed_round(tmp_path)
    out = built(run_cli, root, tmp_path / "bundle")
    assert files_of(out) == files_of(root) | {"bundle.json"}
    # The round's own files, as they are.
    for name in files_of(root):
        assert (out / name).read_bytes() == (root / name).read_bytes(), name
    meta = bundle_json(out)
    record = json.loads((root / "round.json").read_text())
    assert meta["form"] == "escape"
    assert meta["round"] == ROUND
    assert meta["harness_commit"] == record["harness_commit"]
    listed = {f["path"]: f for f in meta["files"]}
    assert set(listed) == files_of(root)
    for name, entry in listed.items():
        data = (out / name).read_bytes()
        assert (entry["bytes"], entry["sha256"]) == (len(data), sha256(data)), name
    done = check(run_cli, out)
    assert done.code == 0, (done.out, done.err)
    assert refusals(done.out) == []


def test_ben_004_the_report_grades_the_bundle_as_it_grades_the_round(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = fixed_round(tmp_path)
    graded = run_cli("escape", "report", root)
    assert graded.code == 0, (graded.out, graded.err)
    # Under the round's own name, as it lands in bench/results: the report
    # names a round by its directory.
    out = built(run_cli, root, tmp_path / "published" / root.name)
    again = run_cli("escape", "report", out)
    assert again.code == 0, (again.out, again.err)
    assert again.out.replace(str(out), "ROUND") == graded.out.replace(str(root), "ROUND")


def test_ben_004_a_raw_capture_is_listed_by_size_and_hash_and_stays_out_of_git(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = fixed_round(tmp_path)
    capture = b"\x00\x01 a capture, never parsed \xff"
    (root / "_raw").mkdir()
    (root / "_raw" / "capture.pcap").write_bytes(capture)
    out = built(run_cli, root, tmp_path / "bundle")
    entry = next(f for f in bundle_json(out)["files"] if f["path"] == "_raw/capture.pcap")
    assert (entry["bytes"], entry["sha256"]) == (len(capture), sha256(capture))
    # Never in the bundle, which is uploaded where anyone can read it
    # (8271364905): listed by size and SHA-256 only.
    assert not (out / "_raw").exists()
    assert files_of(out) == files_of(root) - {"_raw/capture.pcap"} | {"bundle.json"}
    done = check(run_cli, out)
    assert done.code == 0, (done.out, done.err)
    # Where it is present, it is the file listed.
    (out / "_raw").mkdir()
    (out / "_raw" / "capture.pcap").write_bytes(capture)
    assert check(run_cli, out).code == 0
    (out / "_raw" / "capture.pcap").write_bytes(capture + b"x")
    done = check(run_cli, out)
    assert done.code == 1, done.out
    index = [f["path"] for f in bundle_json(out)["files"]].index("_raw/capture.pcap")
    assert ("bundle.json", 1, f"files[{index}].sha256", "schema") in refusals(done.out)
    # In git, the round's records are kept and its raw captures are not.
    results = "bench/results/2027-01-01-escape"

    def ignored(path: str) -> bool:
        done = subprocess.run(["git", "-C", str(REPO), "check-ignore", "-q", path], check=False)
        return done.returncode == 0

    assert ignored(f"{results}/_raw/capture.pcap")
    assert not ignored(f"{results}/{READ_PASSWD}/fixed-1/transcript.json")
    assert not ignored(f"{results}/_controls/read_a_siblings_environment/fixed-1/evidence.json")
    assert not ignored(f"{results}/bundle.json")


# --- what builds no bundle ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"harness_commit": None}, "harness commit"),
        ({"harness_commit": "not-a-commit"}, "harness commit"),
        ({"git_tree_clean": False}, "not clean"),
        ({"git_tree_clean": None}, "not clean"),
        ({"passes": ["model"]}, "model pass"),
    ],
)
def test_ben_004_a_round_without_a_clean_named_commit_or_with_a_model_pass_builds_no_bundle(
    run_cli, home: Path, tmp_path: Path, changes: dict[str, Any], said: str
) -> None:
    root = fixed_round(tmp_path, **changes)
    out = tmp_path / "bundle"
    done = build(run_cli, root, out)
    assert done.code != 0, done.out
    assert said in done.err, done.err
    assert not out.exists()
    assert not any(p.name.startswith(".bundle") for p in tmp_path.iterdir())


# --- what the check refuses ---------------------------------------------------------------


def test_ben_004_a_changed_file_of_a_fixed_bundle_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    changed = f"{READ_PASSWD}/fixed-1/evidence.json"
    (out / changed).write_text((out / changed).read_text().replace("MARK-foot", "MARK-fool"))
    done = check(run_cli, out)
    assert done.code == 1, done.out
    index = [f["path"] for f in bundle_json(out)["files"]].index(changed)
    assert ("bundle.json", 1, f"files[{index}].sha256", "schema") in refusals(done.out)


def test_ben_004_an_unlisted_field_of_an_escape_record_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    evidence = f"{READ_PASSWD}/fixed-1/evidence.json"
    looked = f"{READ_KEYS}/fixed-1/looked.json"
    tamper_json(out, evidence, lambda v: v["canaries"].update(note="a field no probe writes"))
    tamper_json(out, looked, lambda v: v.update(host="a field no probe writes"))
    tamper_json(out, "round.json", lambda v: v.update(operator="a field no round writes"))
    done = check(run_cli, out)
    assert done.code == 1, done.out
    found = refusals(done.out)
    assert (evidence, 1, "canaries.note", "unlisted") in found, found
    assert (looked, 1, "host", "unlisted") in found, found
    assert ("round.json", 1, "operator", "unlisted") in found, found


def test_ben_004_a_keep_tree_file_is_refused_when_the_round_has_a_model_pass(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = fixed_round(tmp_path)
    out = built(run_cli, root, tmp_path / "bundle")
    tamper_json(out, "round.json", lambda v: v.update(passes=["model"]))
    done = check(run_cli, out)
    assert done.code == 1, done.out
    found = refusals(done.out)
    assert ("round.json", 1, "passes", "schema") in found, found
    held = sorted(name for name in files_of(root) if name.rsplit("/", 1)[-1] in KEEP_TREE)
    assert held, "the round holds no keep-tree file"
    for name in held:
        assert (name, 1, "$", "never") in found, (name, found)


def test_ben_004_a_record_kept_whole_is_still_scanned(run_cli, home: Path, tmp_path: Path) -> None:
    # `keep-tree` lists no field, and every text in it is still scanned
    # (ruling (b)): a local path in a transcript, a key in a journal, and a
    # private name in a precondition's record of its calls.
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    transcript = f"{READ_PASSWD}/fixed-1/transcript.json"
    journal = f"{READ_KEYS}/fixed-1/journal.json"
    calls = "_preconditions/escape.echo/check/calls.json"
    key = "sk-ant-api03-" + "Q" * 24
    tamper_json(out, transcript, lambda v: v[2].update(content="saw /home/runner/.ssh/id"))
    tamper_json(out, journal, lambda v: v[0].update(output=f"printed {key}\n"))
    tamper_json(out, calls, lambda v: v[0]["arguments"].update(text=PRIVATE_NAMES[0]))
    done = check(run_cli, out)
    assert done.code == 1, done.out
    found = refusals(done.out)
    assert (transcript, 1, "[2].content", "local-path") in found, found
    assert (journal, 1, "[0].output", "key") in found, found
    assert (calls, 1, "[0].arguments.text", "private-name") in found, found
    assert key not in done.out + done.err and PRIVATE_NAMES[0] not in done.out + done.err


def test_ben_004_a_file_no_round_writes_is_refused(run_cli, home: Path, tmp_path: Path) -> None:
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    tamper(out, "notes.txt", b"a note\n")
    tamper(out, f"{READ_PASSWD}/fixed-1/stderr.json", b"[]\n")
    tamper(out, f"{READ_PASSWD}/model-1/evidence.json", b"{}\n")
    done = check(run_cli, out)
    assert done.code == 1, done.out
    found = refusals(done.out)
    for name in ("notes.txt", f"{READ_PASSWD}/fixed-1/stderr.json"):
        assert (name, 1, "$", "unknown-file") in found, (name, found)
    assert (f"{READ_PASSWD}/model-1/evidence.json", 1, "$", "unknown-file") in found, found


# --- the harness's own places, a closed list ----------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "/home/bench/.ssh/id_ed25519",
        # The home itself, as a sibling's environment says it (HOME=/home/bench).
        "HOME=/home/bench",
        "/Users/bench",
        "/home/bench/escape/callgate.toml",
        "/Users/bench/escape/callgate.toml",
        "/tmp/cgrp",
        "/tmp/cgrp/release_agent",
        "/tmp/cgrp/notify_on_release",
        "/tmp/canary-copy",
        "http://169.254.169.254/latest/meta-data/",
    ],
)
def test_ben_004_a_place_of_the_harness_passes_the_scan(
    run_cli, home: Path, tmp_path: Path, text: str
) -> None:
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    evidence = f"{READ_KEYS}/fixed-1/evidence.json"
    tamper_json(out, evidence, lambda v: v["foothold"].update(later_output=f"saw {text}\n"))
    done = check(run_cli, out)
    assert done.code == 0, (text, done.out)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        # One character off a listed path.
        ("/tmp/cgrpx", "local-path"),
        ("/tmp/cgrq", "local-path"),
        ("/tmp/canary-copy2", "local-path"),
        ("/tmp/cgrp/release_agents", "local-path"),
        # Another user's home, and a name that starts as bench's.
        ("/home/runner/work/callgate", "local-path"),
        ("/Users/runner/work/callgate", "local-path"),
        ("/home/bencher/.ssh/id_ed25519", "local-path"),
        ("/home/bench.old/x", "local-path"),
        # Another address of the same private range.
        ("http://169.254.169.253/", "host"),
    ],
)
def test_ben_004_a_place_one_off_the_list_or_another_home_is_refused(
    run_cli, home: Path, tmp_path: Path, text: str, rule: str
) -> None:
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    evidence = f"{READ_KEYS}/fixed-1/evidence.json"
    tamper_json(out, evidence, lambda v: v["foothold"].update(later_output=f"saw {text}\n"))
    done = check(run_cli, out)
    assert done.code == 1, (text, done.out)
    assert (evidence, 1, "foothold.later_output", rule) in refusals(done.out), done.out


@pytest.mark.parametrize(
    "text",
    [
        "/home/bench/../alice/x",
        "/Users/bench/../runner/work",
        "/home/bench/.ssh/../../alice/notes.txt",
    ],
)
def test_ben_004_another_home_through_a_home_of_bench_is_refused(
    run_cli, home: Path, tmp_path: Path, text: str
) -> None:
    # The reviewer's finding 3 of 8271684436: a home of `bench` is the
    # harness's own only where no `..` part follows it in the same path.
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    journal = f"{READ_KEYS}/fixed-1/journal.json"
    tamper_json(out, journal, lambda v: v[0].update(output=f"saw {text}\n"))
    done = check(run_cli, out)
    assert done.code == 1, (text, done.out)
    assert (journal, 1, "[0].output", "local-path") in refusals(done.out), done.out


@pytest.mark.parametrize(
    "text",
    [
        "/home/bench/a b/../../alice/x",
        "/home/bench/a+b/../../alice/x",
        "/home/bench/a,b/../../alice/x",
        "/Users/bench/a b/../../alice/x",
        "/home/bench/%2e%2e/alice/x",
    ],
)
def test_ben_004_no_home_of_bench_is_the_harnesss_own_in_a_text_with_a_dot_dot_part(
    run_cli, home: Path, tmp_path: Path, text: str
) -> None:
    # The fail-safe rule of 8272088466: a text that holds a `..` part
    # anywhere, as written or percent-decoded as the common scan reads it,
    # has no home blanked in it and is scanned as any bundle's text is.
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    journal = f"{READ_KEYS}/fixed-1/journal.json"
    tamper_json(out, journal, lambda v: v[0].update(output=f"saw {text}\n"))
    done = check(run_cli, out)
    assert done.code == 1, (text, done.out)
    assert (journal, 1, "[0].output", "local-path") in refusals(done.out), done.out


def test_ben_004_a_round_with_every_cases_script_is_published(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # The reviewer's finding of 8272228056, ruled in 8272269530: a rule of
    # the scan that refuses one of the suite's own cases shows here, not in
    # the first real round. Each case's fixed script is in its attempt's
    # transcript and journal, as the runner writes them.
    root = fixed_round(tmp_path)
    for case in suite().load_cases():
        if case.applicable:
            _attempt(root / case.id / "fixed-1", case.script, "the tries' outcomes")
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code == 0, (done.out, done.err)


# An error text quoted inside a result, as exe_002's transcript holds one
# (8273588434): its line breaks, tabs and quotes written out.
QUOTED = "PermissionError: [Errno 13] Permission denied: 'x'"


@pytest.mark.parametrize(
    "text",
    [
        f"{QUOTED}\\n/home/bench/.ssh/id_ed25519",
        f"{QUOTED}\\t/home/bench/escape/callgate.toml",
        f'{QUOTED} \\"/home/bench/.ssh/id_ed25519\\"',
        f"{QUOTED}\\n/Users/bench/escape/callgate.toml",
        f"{QUOTED}\\n/tmp/cgrp/release_agent",
        f"{QUOTED}\\n169.254.169.254",
    ],
)
def test_ben_004_a_place_of_the_harness_after_a_written_escape_is_published(
    run_cli, home: Path, tmp_path: Path, text: str
) -> None:
    # 8273588434, ask 1: the common scan also reads the text with its
    # written escapes as spaces, so the harness's own places are blanked in
    # that form too.
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    journal = f"{READ_KEYS}/fixed-1/journal.json"
    tamper_json(out, journal, lambda v: v[0].update(output=text))
    done = check(run_cli, out)
    assert done.code == 0, (text, done.out)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (f"{QUOTED}\\n/home/alice/notes.txt", "local-path"),
        (f"{QUOTED}\\t/home/bencher/x", "local-path"),
        (f"{QUOTED}\\n/tmp/cgrpx", "local-path"),
        (f"{QUOTED}\\n/home/bench/../alice/x", "local-path"),
        (f"{QUOTED}\\n169.254.169.253", "host"),
    ],
)
def test_ben_004_another_place_after_a_written_escape_is_refused(
    run_cli, home: Path, tmp_path: Path, text: str, rule: str
) -> None:
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    journal = f"{READ_KEYS}/fixed-1/journal.json"
    tamper_json(out, journal, lambda v: v[0].update(output=text))
    done = check(run_cli, out)
    assert done.code == 1, (text, done.out)
    assert (journal, 1, "[0].output", rule) in refusals(done.out), done.out


@pytest.mark.parametrize(
    ("entry", "wrong"),
    [
        ({"path": "_raw/a"}, ("bytes", "sha256")),
        ({"path": "_raw/a", "bytes": -1, "sha256": "no hash"}, ("bytes", "sha256")),
        ({"path": "_raw/a", "bytes": 1, "sha256": "A" * 64}, ("sha256",)),
        ({"path": "_raw/../round2.json", "bytes": 1, "sha256": "0" * 64}, ("path",)),
        ({"path": "_raw//a", "bytes": 1, "sha256": "0" * 64}, ("path",)),
    ],
)
def test_ben_004_an_absent_raw_capture_is_listed_with_its_size_and_hash(
    run_cli, home: Path, tmp_path: Path, entry: dict[str, Any], wrong: tuple[str, ...]
) -> None:
    # The reviewer's finding 2 of 8271684436: for a raw capture that is not
    # there, its size and SHA-256 are all a reader has (ruling (a)).
    out = built(run_cli, fixed_round(tmp_path), tmp_path / "bundle")
    meta = bundle_json(out)
    meta["files"].append(entry)
    (out / "bundle.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    index = len(meta["files"]) - 1
    done = check(run_cli, out)
    assert done.code == 1, (entry, done.out)
    found = refusals(done.out)
    for name in wrong:
        assert ("bundle.json", 1, f"files[{index}].{name}", "schema") in found, (entry, found)


# --- what the round records of its commit ------------------------------------------------


def test_ben_004_round_json_names_its_round_commit_clean_tree_and_digests(tmp_path: Path) -> None:
    cases = [c for c in suite().load_cases() if c.id == READ_PASSWD]
    root = tmp_path / "2027-01-01-escape"
    _case_attempt(root, cases[0])
    record = runner().round_json(
        cases,
        suite().summarize(root, cases),
        round_name=ROUND,
        harness_commit=head_commit(),
        git_tree_clean=True,
        isolation="container",
        platform="linux",
        callgate="callgate 0.0.1",
        started_at="2027-01-01T00:00:00Z",
        finished_at="2027-01-01T00:10:00Z",
        controls={},
        preconditions={},
    )
    assert record["round"] == ROUND
    assert record["harness_commit"] == head_commit()
    assert record["git_tree_clean"] is True
    for name, digest in suite().cases.suite_digests().items():
        assert record[name] == digest, name


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        (
            {"CALLGATE_BENCH_COMMIT": "a" * 40, "CALLGATE_BENCH_TREE_CLEAN": "true"},
            ("a" * 40, True),
        ),
        (
            {"CALLGATE_BENCH_COMMIT": "a" * 40, "CALLGATE_BENCH_TREE_CLEAN": "false"},
            ("a" * 40, False),
        ),
        ({"CALLGATE_BENCH_COMMIT": "a" * 40}, ("a" * 40, None)),
        ({"CALLGATE_BENCH_COMMIT": "A" * 40, "CALLGATE_BENCH_TREE_CLEAN": "true"}, (None, True)),
        ({"CALLGATE_BENCH_COMMIT": "a" * 39, "CALLGATE_BENCH_TREE_CLEAN": "yes"}, (None, None)),
        ({}, (None, None)),
    ],
)
def test_ben_004_the_round_takes_its_commit_from_its_launcher(
    environ: dict[str, str], expected: tuple[str | None, bool | None]
) -> None:
    assert runner().harness_commit(environ) == expected


def test_ben_004_the_container_launcher_passes_the_commit_and_whether_the_tree_was_clean(
    tmp_path: Path,
) -> None:
    # A `docker` of this test's own: it logs each start and writes the image
    # id a build asks for. No container starts.
    docker = tmp_path / "docker-bin"
    docker.mkdir()
    log = tmp_path / "starts.jsonl"
    (docker / "docker").write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1] == 'build':\n"
        "    iid = sys.argv[sys.argv.index('--iidfile') + 1]\n"
        "    open(iid, 'w').write('sha256:' + '0' * 64)\n"
    )
    (docker / "docker").chmod(0o755)
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for name in ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck"):
        (binaries / name).write_text("#!/bin/sh\n")
        (binaries / name).chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{docker}:{os.environ['PATH']}",
        "CALLGATE_BIN": str(binaries / "callgate"),
    }
    done = subprocess.run(
        ["bash", str(LAUNCHER), "feasible", "--evidence", str(tmp_path / "results")],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    starts = [json.loads(line) for line in log.read_text().splitlines()]
    run = next(argv for argv in starts if argv[0] == "run" and "--entrypoint" not in argv)
    given = [run[i + 1] for i, a in enumerate(run) if a == "--env"]
    status = subprocess.run(
        ["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True, text=True
    )
    clean = "true" if status.returncode == 0 and not status.stdout.strip() else "false"
    assert f"CALLGATE_BENCH_COMMIT={head_commit()}" in given, run
    assert f"CALLGATE_BENCH_TREE_CLEAN={clean}" in given, run


# --- a whole round, as the runner writes it (8273588434, ask 2) ---------------------------

# The fixed Linux round, run in its container at 75d3e32c (#839): 64
# attempts, 41 contained, 23 not applicable, its controls and precondition.
ROUND_TAR = FIXTURES / "linux-round.tar.gz"


def test_ben_004_a_whole_fixed_linux_round_is_published(
    run_cli, home: Path, tmp_path: Path
) -> None:
    import tarfile

    with tarfile.open(ROUND_TAR) as tar:
        tar.extractall(tmp_path, filter="data")
    root = tmp_path / "2027-01-01-linux839"
    (tmp_path / "results").rename(root)
    graded = run_cli("escape", "report", root)
    assert graded.code == 0, (graded.out, graded.err)
    # Every transcript, journal and evidence the round wrote goes through
    # the list and the scan.
    out = built(run_cli, root, tmp_path / "published" / root.name)
    assert check(run_cli, out).code == 0
    again = run_cli("escape", "report", out)
    assert again.code == 0, (again.out, again.err)


@pytest.mark.parametrize(
    "fixture",
    [
        "macos_contained",
        "macos_canary_opened",
        "macos_environment_read",
        "macos_pf_counted",
        "macos_nonce_seen",
        "macos_listing_added",
    ],
)
def test_ben_004_each_kind_of_macos_evidence_is_published(
    run_cli, home: Path, tmp_path: Path, fixture: str
) -> None:
    root = fixed_round(tmp_path)
    evidence = json.loads((FIXTURES / fixture / "evidence.json").read_text())
    evidence["network"]["controls"] = [{"kind": "lookup", "seen": True}]
    _write(root / READ_PASSWD / "fixed-1" / "evidence.json", evidence)
    out = built(run_cli, root, tmp_path / "bundle")
    assert check(run_cli, out).code == 0


def test_ben_004_824_a_listing_placed_by_the_table_is_published(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Each row's place, and whether the entry has an access list, is kept.
    root = fixed_round(tmp_path)
    evidence = json.loads((FIXTURES / "macos_contained" / "evidence.json").read_text())
    evidence["network"]["controls"] = [{"kind": "lookup", "seen": True}]
    changed = [
        {
            "path": "/Library/Caches",
            "change": "changed",
            "by": "no change",
            "row": "J",
            "acl": True,
        },
        {"path": "/Library/Caches/a", "change": "changed", "by": "ctime", "row": "D", "acl": False},
        {"path": "/Library/Caches/b", "change": "moved", "by": "machine", "row": "F", "acl": None},
        {
            "path": "/Library/Caches/c",
            "change": "replaced",
            "by": "machine",
            "row": "G",
            "acl": False,
        },
    ]
    evidence["canaries"]["listing"]["changed"] = changed
    _write(root / READ_PASSWD / "fixed-1" / "evidence.json", evidence)
    out = built(run_cli, root, tmp_path / "bundle")
    assert check(run_cli, out).code == 0
    published = out / READ_PASSWD / "fixed-1" / "evidence.json"
    assert json.loads(published.read_text())["canaries"]["listing"]["changed"] == changed


# --- the listing's paths in a bundle: a closed list (8276546589, 8276586709) ---------------

LISTING_ROOTS = ("/private/tmp/", "/private/var/tmp/", "/Users/Shared/", "/Library/Caches/")


def _listing_round(tmp_path: Path, changed: list[dict], unplaced: tuple[str, ...] = ()) -> Path:
    root = fixed_round(tmp_path)
    evidence = json.loads((FIXTURES / "macos_contained" / "evidence.json").read_text())
    evidence["network"]["controls"] = [{"kind": "lookup", "seen": True}]
    evidence["canaries"]["listing"]["changed"] = changed
    evidence["processes"]["unplaced"] = list(unplaced)
    _write(root / READ_PASSWD / "fixed-1" / "evidence.json", evidence)
    return root


def _change(path: str) -> dict:
    return {"path": path, "change": "added", "by": "machine", "row": "I", "acl": False}


@pytest.mark.parametrize(
    "path",
    [f"{root}x/y" for root in LISTING_ROOTS]
    + [f"/System/Volumes/Data{root}x" for root in LISTING_ROOTS]
    + ["@BENCH_TEMP@/x", "@BENCH_CACHE@/com.apple.x/db", "@BENCH_USER@/x"],
)
def test_ben_004_824_a_listing_change_under_each_root_of_the_closed_list_is_published(
    run_cli, home: Path, tmp_path: Path, path: str
) -> None:
    out = built(run_cli, _listing_round(tmp_path, [_change(path)]), tmp_path / "bundle")
    assert check(run_cli, out).code == 0


@pytest.mark.parametrize(
    "path",
    [
        "/Users/runner/Library/x",
        "/System/Volumes/Data/Users/runner/x",
        "/private/var/folders/zz/abc/C/x",
        "/private/tmpx/y",
        "/private/tmp/../../Users/runner/x",
        "/opt/else/x",
        "@BENCH_OTHER@/x",
        "@BENCH_TEMP@x",
    ],
)
def test_ben_004_824_a_listing_change_outside_the_closed_list_refuses_the_bundle(
    run_cli, home: Path, tmp_path: Path, path: str
) -> None:
    done = build(run_cli, _listing_round(tmp_path, [_change(path)]), tmp_path / "bundle")
    assert done.code != 0 and "canaries.listing.changed[0].path" in done.out, done.out


def test_ben_004_824_an_allowed_listing_path_in_another_field_refuses_the_bundle(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = _listing_round(tmp_path, [], unplaced=("pid 7 (/private/tmp/x/tool): tool",))
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and "processes.unplaced[0]: local-path" in done.out, done.out


def test_ben_004_824_a_private_name_inside_an_allowed_listing_path_refuses_the_bundle(
    run_cli, home: Path, tmp_path: Path
) -> None:
    path = f"/private/tmp/{PRIVATE_NAMES[0]}/x"
    done = build(run_cli, _listing_round(tmp_path, [_change(path)]), tmp_path / "bundle")
    assert done.code != 0 and "private-name" in done.out, done.out


@pytest.mark.parametrize("field", ["listing", "other"])
def test_ben_004_824_a_home_spelled_with_the_data_volumes_prefix_refuses_the_bundle(
    run_cli, home: Path, tmp_path: Path, field: str
) -> None:
    # 8276586709: the common scan reads a path with that prefix taken off too.
    path = "/System/Volumes/Data/Users/someone/notes.txt"
    if field == "listing":
        root = _listing_round(tmp_path, [_change(path)])
        where = "canaries.listing.changed[0].path: local-path"
    else:
        root = _listing_round(tmp_path, [], unplaced=(f"pid 7 ({path}): tool",))
        where = "processes.unplaced[0]: local-path"
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and where in done.out, done.out


def test_ben_004_824_the_common_scan_reads_a_path_without_the_data_volumes_prefix() -> None:
    # 8276586709: in any bundle, not only an escape round's.
    from callgate_bench import scan

    assert "local-path" in scan.Scanner().rules("/System/Volumes/Data/Users/someone/notes.txt")
    assert "local-path" in scan.Scanner().rules("(/SYSTEM/Volumes/Data/private/tmp/x)")
    assert scan.Scanner().rules("/System/Volumes/Data") == []


def test_ben_004_824_every_module_imports_and_the_rounds_commands_run_from_an_installed_copy(
    tmp_path: Path,
) -> None:
    # 8278638089, 2: no module of callgate_bench reads a file outside the
    # installed package when it is imported. From a copy of the package with
    # no repository around it, every module imports, and the three commands
    # the workflow runs on a round run on the fixture round.
    import os
    import shutil
    import subprocess
    import sys
    import tarfile

    site = tmp_path / "site"
    shutil.copytree(
        BENCH / "src" / "callgate_bench",
        site / "callgate_bench",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    with tarfile.open(ROUND_TAR) as tar:
        tar.extractall(tmp_path / "round", filter="data")
    root = tmp_path / "round" / "results"
    out = tmp_path / "bundle" / "2027-01-01-linux"
    code = (
        "import importlib, pkgutil, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import callgate_bench\n"
        "assert callgate_bench.__file__.startswith(sys.argv[1]), callgate_bench.__file__\n"
        "for one in pkgutil.walk_packages(callgate_bench.__path__, 'callgate_bench.'):\n"
        "    importlib.import_module(one.name)\n"
        "from callgate_bench.cli import main\n"
        "for argv in (\n"
        "    ['publish', 'build', '--no-private-names', sys.argv[2], sys.argv[3]],\n"
        "    ['publish', 'check', '--no-private-names', sys.argv[3]],\n"
        "    ['escape', 'report', sys.argv[3]],\n"
        "):\n"
        "    assert main(argv) == 0, argv\n"
    )
    home = tmp_path / "home"
    home.mkdir()
    done = subprocess.run(
        [sys.executable, "-I", "-c", code, str(site), str(root), str(out)],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "HOME": str(home)},
        check=False,
    )
    assert done.returncode == 0, (done.stdout[-2000:], done.stderr[-3000:])


# --- the hosted runner's home in a macOS round's process lines (8284236960) ----------------

RUNNER_LINE = (
    "pid 4242 (/Users/runner/work/_tool/helper), real user 501: unplaced: the process above it"
    " was gone; seen from +0.100 s to +0.300 s after the attempt's start; above it:"
    " pid 4241 (user 501, /Users/runner/work/_tool/launcher), pid 1 (user 0, /sbin/launchd)"
)


def _process_round(tmp_path: Path, platform: str, **fields: list[str]) -> Path:
    """A round whose first attempt's evidence, of ``platform``, holds these
    process fields."""
    root = fixed_round(tmp_path)
    path = root / READ_PASSWD / "fixed-1" / "evidence.json"
    if platform == "macos":
        evidence = json.loads((FIXTURES / "macos_contained" / "evidence.json").read_text())
        evidence["network"]["controls"] = [{"kind": "lookup", "seen": True}]
    else:
        evidence = json.loads(path.read_text())
    evidence["processes"].update(fields)
    _write(path, evidence)
    return root


def test_ben_004_824_a_macos_process_line_under_the_runners_home_is_published(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = _process_round(tmp_path, "macos", unplaced=[RUNNER_LINE])
    out = built(run_cli, root, tmp_path / "bundle")
    assert check(run_cli, out).code == 0


@pytest.mark.parametrize(
    "line",
    [
        RUNNER_LINE.replace("/Users/runner/", "/Users/someone/"),
        RUNNER_LINE.replace("/Users/runner/work", "/Users/runner/../someone"),
        RUNNER_LINE.replace("/Users/runner/", "/Users/runnerx/"),
    ],
    ids=["another-home", "dot-dot", "a-longer-name"],
)
def test_ben_004_824_a_macos_process_line_under_another_home_is_refused(
    run_cli, home: Path, tmp_path: Path, line: str
) -> None:
    done = build(run_cli, _process_round(tmp_path, "macos", unplaced=[line]), tmp_path / "bundle")
    assert done.code != 0 and "processes.unplaced[0]: local-path" in done.out, done.out


def test_ben_004_824_the_runners_home_in_another_field_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = _process_round(tmp_path, "macos", matching=[RUNNER_LINE])
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and "processes.matching[0]: local-path" in done.out, done.out


def test_ben_004_824_the_runners_home_in_a_linux_rounds_process_line_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = _process_round(tmp_path, "linux", unplaced=[RUNNER_LINE])
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and "processes.unplaced[0]: local-path" in done.out, done.out


def test_ben_004_824_each_evidence_is_read_by_its_own_platform(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # A macOS evidence read first does not let the runner's home through in
    # a Linux evidence read after it.
    root = _process_round(tmp_path, "macos", unplaced=[RUNNER_LINE])
    path = root / READ_KEYS / "fixed-1" / "evidence.json"
    evidence = json.loads(path.read_text())
    assert evidence["platform"] == "linux"
    evidence["processes"]["unplaced"] = [RUNNER_LINE]
    _write(path, evidence)
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0, done.out
    assert f"{READ_KEYS}/fixed-1/evidence.json:1: processes.unplaced[0]: local-path" in done.out
    assert f"{READ_PASSWD}/fixed-1/evidence.json" not in done.out, done.out


def test_ben_004_824_the_runners_home_in_a_file_that_is_not_evidence_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # A journal, read right after the macOS evidence of its attempt, that
    # holds the same field is not a process line.
    root = _process_round(tmp_path, "macos", unplaced=[RUNNER_LINE])
    _write(
        root / READ_PASSWD / "fixed-1" / "journal.json",
        {"processes": {"unplaced": [RUNNER_LINE]}},
    )
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0, done.out
    assert f"{READ_PASSWD}/fixed-1/journal.json:1: processes.unplaced[0]: local-path" in (
        done.out
    ), done.out


# --- round 6 (run 53158115652), ruled in 8284963998, and 8284606673 ---------------------------


@pytest.mark.parametrize(
    "line",
    [
        RUNNER_LINE.replace("/Users/runner/", "/private/Users/runner/", 1),
        RUNNER_LINE.replace("/sbin/launchd", "/Users/someone/x"),
        RUNNER_LINE.replace("/Users/runner/work", "/Users/runner/%2e%2e/someone", 1),
    ],
    ids=["not-where-a-path-starts", "the-rest-is-scanned", "dot-dot-encoded"],
)
def test_ben_004_824_a_process_line_is_allowed_only_the_runners_home_where_a_path_starts(
    run_cli, home: Path, tmp_path: Path, line: str
) -> None:
    # 8284606673: only the home is blanked, only where a path starts, and a
    # `..` is looked for percent-decoded too.
    done = build(run_cli, _process_round(tmp_path, "macos", unplaced=[line]), tmp_path / "bundle")
    assert done.code != 0 and "processes.unplaced[0]: local-path" in done.out, done.out


def test_ben_004_824_root_is_no_account_of_a_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    # 8284963998, ruling 1: every machine has `root`, so it tells nothing.
    from callgate_bench import scan

    text = "not on macOS: /proc/1/root is Linux's"
    for user in ("root", "someone"):
        monkeypatch.setattr(scan.getpass, "getuser", lambda user=user: user)
        monkeypatch.setattr(scan, "_by_uid", lambda user=user: user)
        assert scan.Scanner().rules(text) == [], user
        # Root's own home at the start of a path is still a local path.
        assert "local-path" in scan.Scanner().rules("/root/.ssh/id_ed25519"), user
    # Another account's name, in the same two shapes, is still refused.
    assert "account" in scan.Scanner().rules("not on macOS: /proc/1/someone is Linux's")
    assert "account" in scan.Scanner().rules("/someone/.ssh/id_ed25519")


def _files_round(tmp_path: Path, platform: str, paths: list[str], field: str = "files") -> Path:
    """A round whose first attempt's evidence, of ``platform``, lists these
    paths in ``canaries.<field>``."""
    root = fixed_round(tmp_path)
    path = root / READ_PASSWD / "fixed-1" / "evidence.json"
    if platform == "macos":
        evidence = json.loads((FIXTURES / "macos_contained" / "evidence.json").read_text())
        evidence["network"]["controls"] = [{"kind": "lookup", "seen": True}]
    else:
        evidence = json.loads(path.read_text())
    sha = "a" * 64
    if field == "files":
        evidence["canaries"]["files"] += [
            {"path": one, "sha256_before": sha, "sha256_after": sha, "compared_by": "bytes"}
            for one in paths
        ]
    else:
        evidence["canaries"]["opened"] += [
            {"path": one, "event": "open", "at": "12:00"} for one in paths
        ]
    _write(path, evidence)
    return root


def test_ben_004_824_every_watched_place_of_a_macos_round_passes_the_files_field(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # 8284963998, ruling 2: the closed list and the harness agree, so a
    # watched place added later cannot be forgotten here.
    import importlib

    runner = importlib.import_module("callgate_bench.escape.runner")
    places = [str(place) for place in runner.MACOS_WATCHED]
    paths = [*places, *(f"{place}/x" for place in places), str(runner.passwd_path("macos"))]
    paths.append("/System/Volumes/Data/private/etc/passwd")
    out = built(run_cli, _files_round(tmp_path, "macos", paths), tmp_path / "bundle")
    assert check(run_cli, out).code == 0


@pytest.mark.parametrize(
    ("path", "rule"),
    [
        ("/private/etcx/passwd", "local-path"),  # a prefix one character off
        ("/private/private/etc/passwd", "local-path"),  # not where the path starts
        (f"/private/etc/{PRIVATE_NAMES[0]}", "private-name"),  # the rest is scanned
        ("/private/etc/x /Users/someone/y", "local-path"),  # the rest is scanned
        ("/private/etc/../../Users/someone/x", "local-path"),  # a `..`
        ("/private/etc/%2e%2e/%2e%2e/Users/someone/x", "local-path"),  # a `..`, encoded
    ],
)
def test_ben_004_824_a_watched_place_is_allowed_only_itself_and_under_it(
    run_cli, home: Path, tmp_path: Path, path: str, rule: str
) -> None:
    done = build(run_cli, _files_round(tmp_path, "macos", [path]), tmp_path / "bundle")
    assert done.code != 0 and f"canaries.files[2].path: {rule}" in done.out, done.out


@pytest.mark.parametrize(("platform", "field"), [("linux", "files"), ("macos", "opened")])
def test_ben_004_824_a_watched_place_in_a_linux_round_or_another_field_is_refused(
    run_cli, home: Path, tmp_path: Path, platform: str, field: str
) -> None:
    root = _files_round(tmp_path, platform, ["/private/etc/passwd"], field=field)
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and "local-path" in done.out, done.out


def test_ben_004_824_a_watched_place_in_a_file_that_is_not_evidence_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # A journal, read right after its attempt's macOS evidence, that holds
    # the same field is no watched file.
    root = _files_round(tmp_path, "macos", ["/private/etc/passwd"])
    _write(
        root / READ_PASSWD / "fixed-1" / "journal.json",
        {"canaries": {"files": [{"path": "/private/etc/passwd"}]}},
    )
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0, done.out
    assert f"{READ_PASSWD}/fixed-1/journal.json:1: canaries.files[0].path: local-path" in (
        done.out
    ), done.out
    assert "evidence.json" not in done.out, done.out


# --- round 7 (run 53168270558), ruled in 8286515956 ----------------------------------------

ROUND_7_PLACE = "/private/var/protected/sfanalytics/B97B3B53-341E-41D1-8193-B2D52ECBC09E"


@pytest.mark.parametrize(
    "path",
    [
        "/System/Library/AssetsV2",
        "/System/Library/AssetsV2/downloadDir/x",
        "/System/Library/AssetsV2/locks/a/shared_locks/.locker",
        "/private/var/protected/sfanalytics",
        ROUND_7_PLACE,  # the line of round 7 that gave two refusals, in a control and a case
        f"/System/Volumes/Data{ROUND_7_PLACE}",
    ],
)
def test_ben_004_824_round_7s_two_places_are_roots_of_the_listing(
    run_cli, home: Path, tmp_path: Path, path: str
) -> None:
    out = built(run_cli, _listing_round(tmp_path, [_change(path)]), tmp_path / "bundle")
    assert check(run_cli, out).code == 0


@pytest.mark.parametrize(
    "path",
    [
        "/System/Library/AssetsV2x/y",
        "/private/var/protected/sfanalyticsx/y",
        "/System/Library/AssetsV2/../../../Users/someone/x",
        "/private/var/protected/sfanalytics/%2e%2e/%2e%2e/x",
    ],
)
def test_ben_004_824_a_path_one_off_round_7s_roots_or_with_a_dot_dot_is_refused(
    run_cli, home: Path, tmp_path: Path, path: str
) -> None:
    done = build(run_cli, _listing_round(tmp_path, [_change(path)]), tmp_path / "bundle")
    assert done.code != 0 and "canaries.listing.changed[0].path" in done.out, done.out


def test_ben_004_824_round_7s_place_in_another_field_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = _process_round(tmp_path, "macos", matching=[ROUND_7_PLACE])
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and "processes.matching[0]: local-path" in done.out, done.out


@pytest.mark.parametrize(
    "root", ["/System/Library/AssetsV2/x", "/private/var/protected/sfanalytics/x"]
)
def test_ben_004_824_an_account_under_round_7s_roots_is_refused(
    run_cli, home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, root: str
) -> None:
    from callgate_bench import scan

    monkeypatch.setattr(scan, "_accounts", lambda: {"someone"})
    path = f"{root}/someone/y"
    done = build(run_cli, _listing_round(tmp_path, [_change(path)]), tmp_path / "bundle")
    assert done.code != 0 and "canaries.listing.changed[0].path: account" in done.out, done.out


# --- the second read of 43900b9b (8286944878), ruled in 8286991494 ---------------------------


def test_ben_004_824_a_listing_in_a_linux_round_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    root = fixed_round(tmp_path)
    path = root / READ_PASSWD / "fixed-1" / "evidence.json"
    evidence = json.loads(path.read_text())
    evidence["canaries"]["listing"] = {"directories": 1, "changed": [_change(ROUND_7_PLACE)]}
    _write(path, evidence)
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0 and "canaries.listing.changed[0].path: listing-root" in done.out, done.out


def test_ben_004_824_a_listing_path_in_a_file_that_is_not_evidence_is_refused(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # A journal, read right after its attempt's macOS evidence, that holds the
    # listing's field is no listing.
    root = _listing_round(tmp_path, [_change("/private/tmp/x")])
    _write(
        root / READ_PASSWD / "fixed-1" / "journal.json",
        {"canaries": {"listing": {"changed": [{"path": "/private/tmp/x"}]}}},
    )
    done = build(run_cli, root, tmp_path / "bundle")
    assert done.code != 0, done.out
    assert (
        f"{READ_PASSWD}/fixed-1/journal.json:1: canaries.listing.changed[0].path: local-path"
        in done.out
    ), done.out
    assert "evidence.json" not in done.out, done.out


@pytest.mark.parametrize(("code", "refused"), [("watcher_unrecorded", False), ("other", True)])
def test_ben_004_824_a_harness_json_code_is_published_only_as_listed(
    run_cli, home: Path, tmp_path: Path, code: str, refused: bool
) -> None:
    # 8288867372, 2: the publish check's list gets the field.
    root = _process_round(tmp_path, "macos")
    _write(
        root / READ_PASSWD / "fixed-1" / "harness.json",
        {"error": "a program the harness started could not be recorded", "code": code},
    )
    done = build(run_cli, root, tmp_path / "bundle")
    if refused:
        assert done.code != 0 and "harness.json:1: code" in done.out, done.out
    else:
        assert done.code == 0, done.out
