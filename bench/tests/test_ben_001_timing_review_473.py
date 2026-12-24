"""BEN-001 (#445): the five cases the architect's ruling on #473 (after the
tester's read of 0d561d0e) gives builder 2 to pin before the fixes.

- A section-less ELF under ``target/debug/`` reads ``release``: the
  binaries' sections win over their path.
- ``callgate``, ``callgate-worker`` and ``callgate-schema-worker`` that show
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

BINARIES = ("callgate", "callgate-worker", "callgate-schema-worker")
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
