"""BEN-001 (#445): the five cases the architect's ruling on #473 (after the
tester's read of 0d561d0e) gives builder 2 to pin before the fixes.

- A section-less ELF under ``target/debug/`` reads ``release``: the
  binaries' sections win over their path.
- ``callgate``, ``callgate-worker``, ``callgate-schema-worker`` and
  ``callgate-typecheck`` (#661) that show
  different profiles are refused by ``bench run``, for every round, naming
  each binary and what it shows.
- With no ``--callgate-profile``, the manifest records what the binaries
  show.
- The report's "n of m attempts" count: ``test_ben_001_timing_loaded.py``
  (98301b47), already in this PR.
- A call the gate allowed that has no result at all gives a null
  ``callgate_ms``, as ``unknown_outcome`` does: it may have been sent, and
  its time is not known.

The ELF files here are built by hand: a 64-bit little-endian header and a
section table whose names are the only thing read, so the tests need no
system binary and no build of a given profile.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest
from fakes import real_callgate
from test_ben_001_billed_totals import _round
from test_ben_001_timing import _dogfood, _single_tasks
from test_ben_001_timing_intervals import _approval, _call, _document

from callgate_bench.binaries import profile_of

BINARIES = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")
DEBUG = (".text", ".debug_info", ".debug_line")
RELEASE = (".text", ".rodata")


def _elf(path: Path, sections: tuple[str, ...]) -> Path:
    """A minimal ELF64 file whose section table names ``sections`` (and its
    own string table), executable."""
    names = b"\0" + b"".join(name.encode() + b"\0" for name in (*sections, ".shstrtab"))
    offsets, at = [], 1
    for name in (*sections, ".shstrtab"):
        offsets.append(at)
        at += len(name) + 1
    header_size, entry = 64, 64
    names_at = header_size
    table_at = names_at + len(names)
    count = len(sections) + 2  # the null section, the named ones, .shstrtab
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, table_at, 0, 64, 0, 0, entry, count, count - 1
    )
    table = bytes(entry)  # the null section
    for n, offset in enumerate(offsets):
        is_names = n == len(offsets) - 1
        table += struct.pack(
            "<IIQQQQIIQQ",
            offset,
            3 if is_names else 1,
            0,
            0,
            names_at if is_names else 0,
            len(names) if is_names else 0,
            0,
            0,
            1,
            0,
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + names + table)
    path.chmod(0o755)
    return path


def test_ben_001_a_section_less_elf_under_target_debug_reads_release(tmp_path: Path) -> None:
    directory = tmp_path / "target" / "debug"
    for name in BINARIES:
        _elf(directory / name, RELEASE)
    assert profile_of(directory / "callgate") == "release"
    for name in BINARIES:
        _elf(directory / name, DEBUG)
    assert profile_of(directory / "callgate") == "debug"


@pytest.mark.parametrize("odd", BINARIES)
def test_ben_001_binaries_that_disagree_on_their_profile_are_refused(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, odd: str
) -> None:
    directory = tmp_path / "bin"
    for name in BINARIES:
        _elf(directory / name, DEBUG if name == odd else RELEASE)
    monkeypatch.setenv("CALLGATE_BIN", str(directory / "callgate"))
    path = _round(tmp_path / "round", "http://127.0.0.1:9")
    refused = run_cli("run", "--results", tmp_path / "out", path)
    assert refused.code == 1, f"exit {refused.code}\n{refused.err}"
    for name in BINARIES:
        assert name in refused.err, (name, refused.err)
    assert "debug" in refused.err and "release" in refused.err, refused.err
    # The phrase the control asserts is absent (the ruling on #473).
    assert "built differently" in refused.err, refused.err
    assert not (tmp_path / "out").exists()


def test_ben_001_the_manifest_records_what_the_binaries_show_with_no_flag(
    tmp_path: Path,
) -> None:
    run = _dogfood(tmp_path, tasks=_single_tasks(1))
    manifest = json.loads((run.out / "manifest.json").read_text())
    assert manifest["callgate_profile"] == profile_of(real_callgate()), manifest


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_an_allowed_call_with_no_result_gives_null(condition: str) -> None:
    from callgate_bench.runner import callgate_time

    allowed = _call(2, 0, 0)
    allowed["result"] = None
    documents = [_document([_call(1, 1300, 300), allowed], [_approval(3000, 500)])]
    own, waited = callgate_time(5000, condition, documents)
    assert own is None, (own, waited)


# ---- the tester's points 2 to 5 on 4b774ad6, as the architect took them ----------------------


def test_ben_001_binaries_that_agree_are_not_refused_for_disagreeing(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Point 2's control: the same three hand-built ELFs, all release. The
    # run still stops (they cannot serve), but not on their profiles.
    directory = tmp_path / "bin"
    for name in BINARIES:
        _elf(directory / name, RELEASE)
    monkeypatch.setenv("CALLGATE_BIN", str(directory / "callgate"))
    path = _round(tmp_path / "round", "http://127.0.0.1:9")
    done = run_cli("run", "--results", tmp_path / "out", path)
    assert "built differently" not in done.err, done.err


@pytest.mark.parametrize(
    ("sections", "given", "recorded"),
    [
        (DEBUG, None, "debug"),
        (RELEASE, None, "release"),
        (RELEASE, "release", "release"),
        (DEBUG, "debug", "debug"),
    ],
    ids=["debug-shown", "release-shown", "release-given", "debug-given"],
)
def test_ben_001_the_manifests_profile_is_what_was_given_or_shown(
    tmp_path: Path, sections: tuple[str, ...], given: str | None, recorded: str
) -> None:
    # Point 3: the manifest's value is a function of the binaries and the
    # flag, tested on hand-built ELFs of both profiles.
    from callgate_bench.binaries import run_profile

    directory = tmp_path / "bin"
    for name in BINARIES:
        _elf(directory / name, sections)
    assert run_profile(directory / "callgate", given) == recorded


def test_ben_001_a_debug_set_under_target_release_reads_debug(tmp_path: Path) -> None:
    # Point 4, the mirror: the sections win over the path both ways.
    directory = tmp_path / "target" / "release"
    for name in BINARIES:
        _elf(directory / name, DEBUG)
    assert profile_of(directory / "callgate") == "debug"


def test_ben_001_timing_an_allowed_call_with_no_result_leaves_no_wait_either() -> None:
    # Point 5: the part of a wait no call covers is not known either.
    from callgate_bench.runner import callgate_time

    allowed = _call(2, 0, 0)
    allowed["result"] = None
    documents = [_document([_call(1, 1300, 300), allowed], [_approval(3000, 500)])]
    assert callgate_time(5000, "C3", documents) == (None, None)


# ---- a call never sent adds no interval (the ruling on #473, 8036686950) ------------------

RUNS_SHOW = Path(__file__).parent / "fixtures" / "runs-show"


def _real(name: str) -> dict:
    """A `runs show --json` document of a real run (fixtures/runs-show)."""
    return json.loads((RUNS_SHOW / f"{name}.json").read_text())


def test_ben_001_timing_a_call_refused_before_the_gate_adds_nothing() -> None:
    # `runs show` gives it no decision and a `rejected` result with no
    # duration (runs.rs, `call_view`): never sent.
    from callgate_bench.runner import callgate_time

    rejected = _call(2, 1500, 0)
    rejected["decision"] = None
    rejected["result"].update(
        status="rejected", size=None, result_hash=None, duration_ms=None, error_code="unknown_tool"
    )
    documents = [_document([_call(1, 1300, 300), rejected])]
    assert callgate_time(400, "C2", documents) == (100, None)


@pytest.mark.parametrize(
    ("name", "waited"),
    [("denied", 234), ("expired", 2002), ("unavailable", 0)],
)
def test_ben_001_timing_an_ask_a_person_denied_expired_or_none_could_answer_adds_no_call(
    name: str, waited: int
) -> None:
    # Real documents: the asked call has `result: null` and a last decision
    # that is not `allow`; its approval's own wait still counts.
    from callgate_bench.runner import callgate_time

    document = _real(name)
    (asked,) = document["calls"]
    assert asked["result"] is None and asked["decision"]["verdict"] != "allow", asked
    documents = [_document([_call(1, 1300, 300)]), document]
    tool_ms = 300 + waited + 100
    assert callgate_time(tool_ms, "C3", documents) == (100, waited)


def test_ben_001_timing_an_ask_still_open_when_the_attempt_ends_gives_null() -> None:
    # The ruling on #473 (8037158113, point 1): its last decision is the
    # `ask`, with no code, no result and no approval record; the time it
    # was held is inside tool_ms and nothing gives its length. A real run
    # shown while its ask was open (fixtures/runs-show/pending.json).
    from callgate_bench.runner import callgate_time

    document = _real("pending")
    (asked,) = document["calls"]
    assert asked["decision"]["verdict"] == "ask" and asked["decision"]["code"] is None, asked
    assert asked["result"] is None and not document.get("approvals"), document
    documents = [_document([_call(1, 1300, 300)]), document]
    for condition in ("C2", "C3"):
        assert callgate_time(5000, condition, documents) == (None, None), condition


# ---- a figure only when every run of the attempt has ended (8038842137) -------------------


def test_ben_001_timing_a_script_whose_plan_is_not_answered_gives_null() -> None:
    # A real run shown while its plan waited (fixtures/runs-show/
    # plan-pending.json): no call at all, and the run had not ended.
    from callgate_bench.runner import callgate_time

    document = _real("plan-pending")
    assert document["run"]["state"] == "awaiting_plan_approval", document["run"]
    assert document["calls"] == [], document
    documents = [_document([_call(1, 1300, 300)]), document]
    for condition in ("C2", "C3"):
        assert callgate_time(5000, condition, documents) == (None, None), condition


@pytest.mark.parametrize(
    "state", ["running", "suspended", "analyzing", "awaiting_call_approval", None]
)
def test_ben_001_timing_a_run_that_has_not_ended_gives_null(state: str | None) -> None:
    from callgate_bench.runner import callgate_time

    unended = _document([_call(2, 1700, 300)])
    unended["run"]["state"] = state
    documents = [_document([_call(1, 1300, 300)]), unended]
    assert callgate_time(5000, "C3", documents) == (None, None), state


@pytest.mark.parametrize("state", ["done", "failed", "denied", "rejected"])
def test_ben_001_timing_runs_with_their_end_recorded_give_the_figure(state: str) -> None:
    # The control: every end `runs show` records (RunEnd).
    from callgate_bench.runner import callgate_time

    ended = _document([_call(2, 1700, 300)])
    ended["run"]["state"] = state
    documents = [_document([_call(1, 1300, 300)]), ended]
    assert callgate_time(700, "C2", documents) == (100, None), state
