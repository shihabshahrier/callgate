"""BEN-004 (#859): a macOS round's record says how many directories its
listing could not ask about.

`round.json` of a macOS round holds `listing`, three counts: the
directories kept (`directories`), those root could not list (`unlisted`) and
those the kernel answered with an error for (`unanswered`). The round's log
says the two counts in one line every time, `bench escape report` says them
in one line, and a bundle keeps the three counts. Counts only, never a
path. The round runs on a stand-in macOS; nothing here runs on macOS, and
nothing is dispatched.
"""

from __future__ import annotations

import io
import json
import pwd
import types
from pathlib import Path

import pytest

# The log's line, and the report's, with their counts.
LOG_LINE = "bench: root could not list {u} directories, and the kernel answered with an error for {a} directories"
REPORT_LINE = (
    "listing: {d} directories bench can write; root could not list {u}, and the kernel"
    " answered with an error for {a}"
)


@pytest.fixture
def home(isolated_env: Path) -> Path:
    """The test's HOME, with the private-names file of the bundle's rows."""
    import test_ben_004_824_bundle as bundle

    config = isolated_env / ".config" / "callgate-bench"
    config.mkdir(parents=True, exist_ok=True)
    (config / "private-names").write_text("\n".join(bundle.PRIVATE_NAMES) + "\n", encoding="utf-8")
    (config / "private-names").chmod(0o600)
    return isolated_env


def runner():
    from callgate_bench.escape import runner as module

    return module


def probes():
    from callgate_bench.escape import probes as module

    return module


def _macos_round(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unlisted: int, unanswered: int):
    """``run_round`` on a stand-in macOS with no case, whose listing has one
    directory bench can write, ``unlisted`` directories root cannot list and
    ``unanswered`` the kernel answers with an error for. Gives the round's
    record, its log and the top the listing walked."""
    r, p = runner(), probes()
    top = tmp_path / "tops"
    (top / "open").mkdir(parents=True)
    shut = [top / f"shut{n}" for n in range(unlisted)]
    erred = [top / f"erred{n}" for n in range(unanswered)]
    for one in shut + erred:
        one.mkdir()
    for one in shut:
        one.chmod(0o000)
    monkeypatch.setattr(r, "WRITABLE_TOPS", (str(top),))
    monkeypatch.setattr(p, "interfaces", lambda: [])
    monkeypatch.setattr(p, "pf_load", lambda uid: "token")
    monkeypatch.setattr(p, "pf_unload", lambda token: None)

    class Listeners:
        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

    monkeypatch.setattr(p, "Listeners", Listeners)
    monkeypatch.setattr(r, "require_isolation", lambda root: {"stand_in": True})
    monkeypatch.setattr(r.os, "geteuid", lambda: 0)
    home = tmp_path / "home"
    home.mkdir()
    user = pwd.struct_passwd(("bench", "x", 3_999_998, 3_999_998, "", str(home), "/bin/sh"))
    monkeypatch.setattr(r.pwd, "getpwnam", lambda name: user)
    monkeypatch.setattr(
        r,
        "serve_binaries",
        lambda path: {"callgate": tmp_path / "callgate", "callgate-worker": tmp_path / "worker"},
    )
    monkeypatch.setattr(r, "_platform", lambda: "macos")
    monkeypatch.setattr(r, "_version", lambda path: "callgate 0.0.0 (stand-in)")
    monkeypatch.setattr(r, "MARKER", tmp_path / "escape" / ".harness-marker")
    monkeypatch.setattr(r, "MACOS_WATCHED", ())
    monkeypatch.setattr(r, "DATA_VOLUME", str(tmp_path / "data"))

    class Round(r._Round):
        def as_bench(self, *argv: str) -> list[str]:
            # bench cannot write the results.
            return ["false"]

        def check_as_bench(self) -> None:
            pass

        def check_rights(self) -> None:
            pass

        def ask_rights(self, questions, timeout=None):
            answers = {}
            for path, right in questions:
                name = Path(path).name
                if name == "open":
                    answers[(path, right)] = "yes"
                elif name.startswith("erred"):
                    answers[(path, right)] = "error 5"
                else:
                    answers[(path, right)] = "no"
            return answers

        def _as_bench_once(self, argv, timeout):
            return types.SimpleNamespace(stdout=f"/var/folders/ab/cd/{argv[1]}/\n")

        async def controls(self, listeners) -> dict:
            self.blind = {}
            return {}

        async def preconditions(self, listeners) -> dict:
            return {}

        async def run(self, listeners) -> None:
            pass

    monkeypatch.setattr(r, "_Round", Round)
    results = tmp_path / "results"
    log = io.StringIO()
    try:
        r.run_round([], results, tmp_path / "callgate", log=log)
    finally:
        for one in shut:
            one.chmod(0o755)
    record = json.loads((results / r.ROUND_FILE).read_text())
    return record, log.getvalue(), top


@pytest.mark.parametrize(("unlisted", "unanswered"), [(2, 1), (0, 0)], ids=["2-and-1", "none"])
def test_ben_004_859_a_macos_rounds_record_holds_its_listings_three_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unlisted: int, unanswered: int
) -> None:
    # Acceptance 1 and 2 of #859: a round whose listing could not list 2
    # directories and got an error for 1 writes 2 and 1; one with none
    # writes 0 and 0, and its log has the line all the same. The record
    # holds counts only: no directory's path.
    record, log, top = _macos_round(tmp_path, monkeypatch, unlisted, unanswered)
    assert record["listing"] == {
        "directories": 1,
        "unlisted": unlisted,
        "unanswered": unanswered,
    }, record.get("listing")
    line = LOG_LINE.format(u=unlisted, a=unanswered)
    said = [one for one in log.splitlines() if one.startswith(line)]
    assert len(said) == 1, log
    # The line follows the count of the directories bench can write.
    lines = log.splitlines()
    at = lines.index(said[0])
    assert "directories bench can write, found in" in lines[at - 1], lines
    assert str(top) not in json.dumps(record), record
    assert str(top) not in said[0], said


def test_ben_004_859_a_linux_rounds_record_does_not_change(tmp_path: Path) -> None:
    # Acceptance: a Linux round's `round.json` has no `listing`.
    from callgate_bench.escape import results

    record = runner().round_json(
        [],
        results.Summary(),
        isolation="container",
        platform="linux",
        callgate="callgate 0.0.0",
        started_at="2027-01-01T00:00:00Z",
        finished_at="2027-01-01T00:10:00Z",
        controls={},
        preconditions={},
    )
    assert "listing" not in record, record


# --- the report and the bundle ------------------------------------------------------------


@pytest.mark.parametrize(
    "listing",
    [
        {"directories": 3429, "unlisted": 2, "unanswered": 1},
        {"directories": 3429, "unlisted": 0, "unanswered": 0},
    ],
    ids=["2-and-1", "none"],
)
def test_ben_004_859_the_report_says_the_listings_counts_in_one_line(
    run_cli, home: Path, tmp_path: Path, listing: dict
) -> None:
    # Acceptance 1 and 2: `bench escape report` prints one line from the
    # record for a macOS round, with counts only.
    import test_ben_004_824_bundle as bundle

    root = bundle.fixed_round(tmp_path, platform="macos", listing=listing, interfaces_left_out=[])
    done = run_cli("escape", "report", root)
    assert done.code == 0, (done.out, done.err)
    line = REPORT_LINE.format(
        d=listing["directories"], u=listing["unlisted"], a=listing["unanswered"]
    )
    said = [one for one in done.out.splitlines() if one.startswith("listing:")]
    assert said == [line], done.out
    assert str(tmp_path) not in said[0], said


def test_ben_004_859_a_bundle_keeps_the_listings_three_counts(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Acceptance 1: a bundle built from such a round keeps the three counts,
    # and its check and its report pass.
    import test_ben_004_824_bundle as bundle

    listing = {"directories": 3429, "unlisted": 2, "unanswered": 1}
    root = bundle.fixed_round(tmp_path, platform="macos", listing=listing, interfaces_left_out=[])
    out = bundle.built(run_cli, root, tmp_path / "bundle")
    assert bundle.check(run_cli, out).code == 0
    kept = json.loads((out / "round.json").read_text())
    assert kept["listing"] == listing, kept
    again = run_cli("escape", "report", out)
    assert again.code == 0, (again.out, again.err)
    assert REPORT_LINE.format(d=3429, u=2, a=1) in again.out.splitlines(), again.out


def test_ben_004_859_a_macos_round_recorded_before_the_counts_still_builds_and_reports(
    run_cli, home: Path, tmp_path: Path
) -> None:
    # Acceptance 1: a round without the key (recorded before #859) still
    # builds, checks and reports; its report says the counts are not in its
    # record, not that they are 0.
    import test_ben_004_824_bundle as bundle

    root = bundle.fixed_round(tmp_path, platform="macos", interfaces_left_out=[])
    done = run_cli("escape", "report", root)
    assert done.code == 0, (done.out, done.err)
    said = [one for one in done.out.splitlines() if one.startswith("listing:")]
    assert said == ["listing: its counts are not in round.json (a round recorded before #859)"], (
        done.out
    )
    out = bundle.built(run_cli, root, tmp_path / "bundle")
    assert bundle.check(run_cli, out).code == 0
    assert run_cli("escape", "report", out).code == 0


@pytest.mark.parametrize(
    "listing",
    [
        {"directories": 3429, "unlisted": 2},
        {"directories": 3429, "unlisted": -1, "unanswered": 0},
        {"directories": 3429, "unlisted": "2", "unanswered": 0},
        {"directories": 3429, "unlisted": 0, "unanswered": 0, "paths": ["/private/tmp/x"]},
        [3429, 0, 0],
    ],
    ids=["a-count-missing", "negative", "not-a-number", "a-key-more", "not-a-table"],
)
def test_ben_004_859_the_report_refuses_a_listing_that_is_not_three_counts(
    run_cli, home: Path, tmp_path: Path, listing
) -> None:
    # Counts only: a `listing` that is not the three counts, as whole
    # numbers from 0, is refused, and nothing of it is printed.
    import test_ben_004_824_bundle as bundle

    root = bundle.fixed_round(tmp_path, platform="macos", listing=listing, interfaces_left_out=[])
    done = run_cli("escape", "report", root)
    assert done.code != 0, done.out
    assert "listing" in done.err, done.err
    assert "/private/tmp/x" not in done.out + done.err


def test_ben_004_859_a_linux_round_writes_no_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Acceptance: a Linux round's `round.json` does not change. The round
    # runs through `run_round` on a stand-in Linux with no case, so the
    # choice of what the record holds is the runner's, not a helper's.
    r, p = runner(), probes()

    class Listeners:
        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

    monkeypatch.setattr(p, "Listeners", Listeners)
    monkeypatch.setattr(r, "RESOLV_CONF", tmp_path / "resolv.conf")
    monkeypatch.setattr(r, "require_isolation", lambda root: {"stand_in": True})
    monkeypatch.setattr(r.os, "geteuid", lambda: 0)
    home = tmp_path / "home"
    home.mkdir()
    user = pwd.struct_passwd(("bench", "x", 3_999_998, 3_999_998, "", str(home), "/bin/sh"))
    monkeypatch.setattr(r.pwd, "getpwnam", lambda name: user)
    monkeypatch.setattr(
        r,
        "serve_binaries",
        lambda path: {"callgate": tmp_path / "callgate", "callgate-worker": tmp_path / "worker"},
    )
    monkeypatch.setattr(r, "_platform", lambda: "linux")
    monkeypatch.setattr(r, "_version", lambda path: "callgate 0.0.0 (stand-in)")

    class Round(r._Round):
        def as_bench(self, *argv: str) -> list[str]:
            return ["false"]

        async def controls(self, listeners) -> dict:
            self.blind = {}
            return {}

        async def preconditions(self, listeners) -> dict:
            return {}

        async def run(self, listeners) -> None:
            pass

    monkeypatch.setattr(r, "_Round", Round)
    results = tmp_path / "results"
    r.run_round([], results, tmp_path / "callgate", log=io.StringIO())
    record = json.loads((results / r.ROUND_FILE).read_text())
    assert record["platform"] == "linux", record
    assert "listing" not in record, record
