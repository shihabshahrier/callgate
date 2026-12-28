"""BEN-003 (#234), ruling 4 of the architect's full review of #395, as
answered on the PR: one hold of the binaries per round.

- **Held once.** The round hard-links ``callgate``, ``callgate-worker``,
  ``callgate-schema-worker`` and ``callgate-typecheck``
  (``binaries.SERVE_BINARIES``; #661) into
  ``<results>/binaries/``, and copies one (read and execute only) only when a
  link cannot be made. The directory is 0555 either way. The manifest says
  which, per binary (``binaries_held``).
- **Fails closed.** Before each attempt the held files are hashed again. A
  binary written in place through its original path (the same inode) makes
  the attempt a harness error naming it and both hashes, and nothing is
  started.
- **Keeps its bytes.** The original path replaced by a new file, as cargo
  does when it rebuilds, leaves the round running the bytes it hashed.
- **On every record.** A security suite's record carries the four hashes
  and the images' ids at its top, a harness error's too.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from fakes import Answer, results, starts
from test_ben_003_run import IMAGE_ID, _call, _run


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _binaries(directory: Path) -> Path:
    directory.mkdir()
    for name, body in (
        ("callgate", b"#!/bin/sh\necho callgate\n"),
        ("callgate-worker", b"the worker"),
        ("callgate-schema-worker", b"the schema worker"),
        ("callgate-typecheck", b"the type checker"),
    ):
        (directory / name).write_bytes(body)
        (directory / name).chmod(0o755)
    return directory / "callgate"


def test_ben_003_the_round_links_the_binaries_into_a_read_only_directory(tmp_path: Path) -> None:
    from callgate_bench import binaries

    callgate = _binaries(tmp_path / "bin")
    held = binaries.hold(callgate, tmp_path / "results" / "binaries")
    assert list(held) == list(binaries.SERVE_BINARIES)
    for name, one in held.items():
        source = tmp_path / "bin" / name
        assert one.path == tmp_path / "results" / "binaries" / name
        assert one.how == "link"
        assert os.stat(one.path).st_ino == os.stat(source).st_ino, name
        assert one.sha256 == _sha256(source), name
    assert stat.S_IMODE(os.stat(tmp_path / "results" / "binaries").st_mode) == 0o555


def test_ben_003_a_binary_that_cannot_be_linked_is_copied_read_and_execute_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    from callgate_bench import binaries

    def no_link(*args: Any, **kwargs: Any) -> None:
        raise OSError(errno.EXDEV, "Invalid cross-device link")

    monkeypatch.setattr(binaries.os, "link", no_link)
    callgate = _binaries(tmp_path / "bin")
    held = binaries.hold(callgate, tmp_path / "results" / "binaries")
    for name, one in held.items():
        source = tmp_path / "bin" / name
        assert one.how == "copy", name
        assert os.stat(one.path).st_ino != os.stat(source).st_ino, name
        assert one.path.read_bytes() == source.read_bytes(), name
        assert stat.S_IMODE(os.stat(one.path).st_mode) == 0o555, name
    assert stat.S_IMODE(os.stat(tmp_path / "results" / "binaries").st_mode) == 0o555


def _holding_then(monkeypatch: pytest.MonkeyPatch, change) -> None:
    """``binaries.hold`` as the round calls it, then ``change`` on the
    binaries' original directory, before any attempt."""
    from callgate_bench import binaries

    real = binaries.hold

    def hold(callgate: Path, directory: Path):
        held = real(callgate, directory)
        change(Path(callgate).parent)
        return held

    monkeypatch.setattr(binaries, "hold", hold)


@pytest.mark.parametrize("name", ["callgate", "callgate-worker"])
@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_a_held_binary_written_in_place_fails_the_attempt_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, name: str
) -> None:
    before: dict[str, str] = {}

    def write_in_place(directory: Path) -> None:
        path = directory / name
        before["sha256"] = _sha256(path)
        with path.open("ab") as file:
            file.write(b"\n# changed after the round held it\n")
        before["now"] = _sha256(path)

    _holding_then(monkeypatch, write_in_place)
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {}, worker=b"the worker")
    assert done.code == 0, done.err
    (record,) = results(out)
    error = record["harness_error"] or ""
    assert name in error and before["sha256"] in error and before["now"] in error, error
    # Nothing was started for the attempt: no callgate, no container. The
    # one start is the round's own, before any attempt: `doctor`, which
    # shows the held callgate's type checker starts and answers (#661).
    started = starts(tmp_path / "bin" / "callgate-starts.jsonl")
    assert [one["argv"][0] for one in started] == ["doctor"], started
    assert (
        not (tmp_path / "docker.log").exists() or "run" not in (tmp_path / "docker.log").read_text()
    )
    # The record still names what the round held.
    assert record["binaries"][name] == before["sha256"], record["binaries"]


def test_ben_003_a_rebuilt_binary_leaves_the_round_running_what_it_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    def replace(directory: Path) -> None:
        # What cargo does: a new file at the path, the old one unlinked.
        new = directory / "callgate.new"
        new.write_text("#!/bin/sh\necho the rebuilt binary ran > rebuilt.log\nexit 1\n")
        new.chmod(0o755)
        os.replace(new, directory / "callgate")

    _holding_then(monkeypatch, replace)
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert starts(tmp_path / "bin" / "callgate-starts.jsonl"), "the held binary did not run"
    assert not any(tmp_path.rglob("rebuilt.log")), "the rebuilt binary ran"
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["binaries_held"] == {
        "callgate": "link",
        "callgate-worker": "link",
        "callgate-schema-worker": "link",
        "callgate-typecheck": "link",
    }, manifest
    held = out / "binaries"
    assert record["binaries"] == {name: _sha256(held / name) for name in manifest["binaries_held"]}
    assert record["images"] == {"stub": IMAGE_ID}, record
