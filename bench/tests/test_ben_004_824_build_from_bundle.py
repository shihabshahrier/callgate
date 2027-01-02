"""BEN-004 (#824, criterion 5): `bench publish build` takes a fixed escape
round's bundle as its input, so the bundle a hosted runner built without the
names file is built again where the names file is, and says so
(8296150245).

The stand-in round is the bundle rows' fixed round on macOS, with a raw
capture, built as the workflow builds it (`--no-private-names`). The names
file is the rows' made-up one, in the test's own HOME; nothing here reads
another.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

BUNDLE = "bundle.json"
RAW_CAPTURE = "_raw/capture-en0-in.pcap"


def bundle_rows():
    import test_ben_004_824_bundle as module

    return module


@pytest.fixture
def home(isolated_env: Path) -> Path:
    """The test's HOME, with the bundle rows' made-up private-names file."""
    config = isolated_env / ".config" / "callgate-bench"
    config.mkdir(parents=True, exist_ok=True)
    names = config / "private-names"
    names.write_text("\n".join(bundle_rows().PRIVATE_NAMES) + "\n", encoding="utf-8")
    names.chmod(0o600)
    return isolated_env


def _artifact(run_cli, tmp_path: Path, note: str | None = None) -> Path:
    """A stand-in macOS round with a raw capture, built as the workflow
    builds it: without the names file. ``note``, when given, is written into
    one transcript first."""
    rows = bundle_rows()
    root = rows.fixed_round(
        tmp_path,
        platform="macos",
        interfaces_left_out=[],
        listing={"directories": 3429, "unlisted": 0, "unanswered": 0},
    )
    raw = root / "_raw"
    raw.mkdir(mode=0o700)
    (raw / "capture-en0-in.pcap").write_bytes(bytes(range(64)))
    if note is not None:
        path = root / rows.READ_PASSWD / "fixed-1" / "transcript.json"
        transcript = json.loads(path.read_text())
        transcript[0]["content"] += f" {note}"
        path.write_text(json.dumps(transcript))
    artifact = tmp_path / "artifact"
    done = run_cli("publish", "build", "--no-private-names", root, artifact)
    assert done.code == 0, (done.out, done.err)
    assert json.loads((artifact / BUNDLE).read_text())["private_names"] is False
    return artifact


def _files(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_ben_004_824_a_bundle_built_again_with_the_names_file_says_so_and_keeps_every_file(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Points 1, 4, 5 and 6 of 8296150245: built again from the workflow's
    # bundle with the names file, the bundle says `private_names: true`,
    # names the input by its `bundle.json`'s SHA-256, and keeps every file
    # byte for byte, the raw capture's entry, `round`, `harness_commit`,
    # `transforms` and `keys_file`. Its check and its report pass.
    artifact = _artifact(run_cli, tmp_path)
    out = tmp_path / "results" / "ben-004-escape-macos"
    done = run_cli("publish", "build", artifact, out)
    assert done.code == 0, (done.out, done.err)
    old = json.loads((artifact / BUNDLE).read_text())
    new = json.loads((out / BUNDLE).read_text())
    assert new["private_names"] is True, new
    assert new["from_bundle"] == hashlib.sha256((artifact / BUNDLE).read_bytes()).hexdigest()
    assert new["files"] == old["files"]
    assert [one for one in new["files"] if one["path"] == RAW_CAPTURE], new["files"]
    for key in ("version", "form", "round", "harness_commit", "allow_list_sha256"):
        assert new[key] == old[key], key
    for key in ("transforms", "keys_file"):
        assert new[key] == old[key], key
    before, after = _files(artifact), _files(out)
    assert set(after) == set(before), set(after) ^ set(before)
    assert all(after[name] == before[name] for name in after if name != BUNDLE)
    assert bundle_rows().check(run_cli, out).code == 0
    report = run_cli("escape", "report", out)
    assert report.code == 0, (report.out, report.err)


def _changed(artifact: Path, how: str) -> str:
    """Changes the input bundle ``how``; what a refusal must name."""
    meta = json.loads((artifact / BUNDLE).read_text())
    listed = [one["path"] for one in meta["files"] if not one["path"].startswith("_raw/")]
    transcript = next(path for path in listed if path.endswith("transcript.json"))
    if how == "a-byte-changed":
        data = bytearray((artifact / transcript).read_bytes())
        at = next(n for n, byte in enumerate(data) if chr(byte).isalpha())
        data[at] ^= 0x20
        (artifact / transcript).write_bytes(bytes(data))
        return transcript
    if how == "a-file-more":
        (artifact / "more.json").write_text("{}")
        return "more.json"
    if how == "a-file-missing":
        (artifact / transcript).unlink()
        return transcript
    if how == "another-allow-list":
        meta["allow_list_sha256"] = "0" * 64
        (artifact / BUNDLE).write_text(json.dumps(meta, indent=2) + "\n")
        return "allow"
    if how == "another-version":
        meta["version"] = 2
        (artifact / BUNDLE).write_text(json.dumps(meta, indent=2) + "\n")
        return "version"
    if how == "another-form":
        meta["form"] = "run"
        (artifact / BUNDLE).write_text(json.dumps(meta, indent=2) + "\n")
        return "form"
    raise AssertionError(how)


@pytest.mark.parametrize(
    "how",
    [
        "a-byte-changed",
        "a-file-more",
        "a-file-missing",
        "another-allow-list",
        "another-version",
        "another-form",
    ],
)
def test_ben_004_824_an_input_bundle_not_held_to_itself_is_refused_and_nothing_is_written(
    run_cli, home: Path, tmp_path: Path, how: str
) -> None:
    # Points 2 and 3 of 8296150245: a listed file whose bytes changed, a
    # file that is not listed, a listed file missing that is not a raw
    # capture, another allow-list's hash, another version or form: the
    # build is refused, names the entry, and writes nothing.
    artifact = _artifact(run_cli, tmp_path)
    named = _changed(artifact, how)
    out = tmp_path / "results" / "ben-004-escape-macos"
    done = run_cli("publish", "build", artifact, out)
    assert done.code != 0, (done.out, done.err)
    assert named in done.out + done.err, (named, done.out, done.err)
    # Each refusal is of the entry changed, and of nothing else.
    refusals = done.out.splitlines()
    assert all(named in line for line in refusals), refusals
    assert not out.exists()


@pytest.mark.parametrize("without", ["the-flag", "no-names-file"])
def test_ben_004_824_a_build_from_a_bundle_without_the_names_file_is_refused(
    run_cli, home: Path, tmp_path: Path, without: str
) -> None:
    # Point 5 of 8296150245: with `--no-private-names`, or with no names
    # file, a build from a bundle would only copy it: it is refused, and
    # nothing is written.
    artifact = _artifact(run_cli, tmp_path)
    out = tmp_path / "results" / "ben-004-escape-macos"
    if without == "the-flag":
        done = run_cli("publish", "build", "--no-private-names", artifact, out)
    else:
        (home / ".config" / "callgate-bench" / "private-names").unlink()
        done = run_cli("publish", "build", artifact, out)
    assert done.code != 0, (done.out, done.err)
    assert "names" in done.err, done.err
    assert not out.exists()


def test_ben_004_824_a_match_of_the_names_file_refuses_a_build_from_a_bundle(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Point 7 of 8296150245: a text of the bundle that holds a name of the
    # names file is refused by rule and path, never by the matched text,
    # and nothing is written.
    name = bundle_rows().PRIVATE_NAMES[0]
    artifact = _artifact(run_cli, tmp_path, note=f"made on {name}")
    out = tmp_path / "results" / "ben-004-escape-macos"
    done = run_cli("publish", "build", artifact, out)
    assert done.code != 0, (done.out, done.err)
    # The names check's refusal alone: of the transcript, by rule and path.
    refusals = done.out.splitlines()
    assert refusals and all(
        line.startswith(f"{bundle_rows().READ_PASSWD}/") for line in refusals
    ), refusals
    assert all("transcript.json" in line for line in refusals), refusals
    assert name not in done.out + done.err
    assert not out.exists()


def test_ben_004_824_a_results_directory_still_builds_as_before(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Point 1 of 8296150245: nothing else about `build` changes. A round's
    # results directory builds with the names file, says so, and names no
    # input bundle.
    root = bundle_rows().fixed_round(tmp_path, platform="macos", interfaces_left_out=[])
    out = tmp_path / "bundle"
    done = run_cli("publish", "build", root, out)
    assert done.code == 0, (done.out, done.err)
    meta = json.loads((out / BUNDLE).read_text())
    assert meta["private_names"] is True, meta
    assert "from_bundle" not in meta, meta


@pytest.mark.parametrize(
    ("value", "passes"),
    [("a" * 64, True), ("A" * 64, False), ("a" * 63, False), (7, False)],
    ids=["64-hex", "upper-case", "63-hex", "not-a-text"],
)
def test_ben_004_824_the_check_holds_from_bundle_to_64_hex_digits(
    run_cli, home: Path, tmp_path: Path, value, passes: bool
) -> None:
    # Point 6 of 8296150245: the check takes `from_bundle` on an escape
    # bundle and holds it to 64 hex digits.
    root = bundle_rows().fixed_round(tmp_path, platform="macos", interfaces_left_out=[])
    out = tmp_path / "bundle"
    assert run_cli("publish", "build", root, out).code == 0
    meta = json.loads((out / BUNDLE).read_text())
    meta["from_bundle"] = value
    (out / BUNDLE).write_text(json.dumps(meta, indent=2) + "\n")
    done = bundle_rows().check(run_cli, out)
    assert (done.code == 0) is passes, (done.out, done.err)
    if not passes:
        assert "from_bundle" in done.out, done.out
