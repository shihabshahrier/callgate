"""BEN-006 (#702): what the builder's rows add to the tester's: neither
private file's text reaches any output, an account's name is one in a path,
the check holds ``bundle.json`` to the files, the report of a bundle says what
the report of its results says of files that stay behind, and the page's
numbers for a gated round.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest
from test_ben_006_publish import (
    MADE_UP_ADDRESS,
    PRIVATE_NAMES,
    _decisions,
    build,
    built,
    bundle_json,
    cut_of,
    edit_line,
    files_of,
    home,  # noqa: F401 - a fixture
    lines,
    one,
    refusals,
    response,
    set_text,
    sha256,
    tamper,
    write_results,
)

from callgate_bench import publish, scan

SECRET = "PLAINCANARY702VALUE"
ANSWER = ["body", "content", 0, "text"]


def _config(home: Path) -> Path:  # noqa: F811
    return home / ".config" / "callgate-bench"


def _plant(run_cli, results: Path, out: Path, text: str):
    """The check of a bundle whose model answered ``text``."""
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]
    tamper(out, transcript, edit_line(5, set_text(ANSWER, text)))
    return run_cli("publish", "check", out), transcript


# --- the private files' text is in no output (8167955548) ---------------------------------


@pytest.mark.parametrize(
    "content",
    [
        f"{SECRET}\n",  # a line that is no NAME=value
        f"{SECRET}={SECRET}'\n",  # a value a key cannot have
        f"{SECRET}=x\n{SECRET}=y\n",  # a name twice
    ],
)
def test_ben_006_a_keys_file_that_cannot_be_read_stops_both_commands_and_none_of_it_is_printed(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    content: str,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (_config(home) / "keys.env").write_text(content, encoding="utf-8")
    (_config(home) / "keys.env").chmod(0o600)
    for done in (
        build(run_cli, results, tmp_path / "second"),
        run_cli("publish", "check", out),
    ):
        assert done.code == 1, done.out + done.err
        assert SECRET not in done.out + done.err
    assert not (tmp_path / "second").exists()


@pytest.mark.parametrize("content", [b"\xff" + SECRET.encode(), b"\n \n"])
def test_ben_006_a_private_names_file_that_cannot_be_read_stops_both_commands(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    content: bytes,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (_config(home) / "private-names").write_bytes(content)
    for done in (
        build(run_cli, results, tmp_path / "second"),
        run_cli("publish", "check", out),
    ):
        assert done.code == 1, done.out + done.err
        assert SECRET not in done.out + done.err


def test_ben_006_a_private_name_is_in_no_output_bundle_json_or_exception(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    held = b"".join((out / name).read_bytes() for name in files_of(out)).decode("utf-8")
    assert not any(name in held for name in PRIVATE_NAMES)
    # As a name in the data: a field's, a tool argument's, and a file's.
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]
    before = (out / transcript).read_bytes()

    def named(event: dict[str, Any]) -> None:
        event[PRIVATE_NAMES[0]] = 1
        event["arguments"][PRIVATE_NAMES[1]] = 1

    tamper(out, transcript, edit_line(4, named))
    tamper(out, f"{PRIVATE_NAMES[0]}.txt", lambda _: b"x")
    done = run_cli("publish", "check", out)
    assert done.code == 1
    assert not any(name in done.out + done.err for name in PRIVATE_NAMES), done.out + done.err
    found = refusals(done.out)
    assert ("*", 1, "$", "unknown-file") in found, found
    assert {(f, n, r) for f, n, _, r in found} >= {
        (transcript, 4, "unlisted"),
        (transcript, 4, "private-name"),
    }, found
    # A failure nobody expected: its own text may hold what was being read.
    tamper(out, transcript, lambda _: before)

    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError(f"while reading {PRIVATE_NAMES[0]}")

    monkeypatch.setattr(publish.Check, "run", broken)
    for done in (
        run_cli("publish", "check", out),
        build(run_cli, results, tmp_path / "second"),
    ):
        assert done.code == 1
        assert "RuntimeError" in done.err
        assert PRIVATE_NAMES[0] not in done.out + done.err
    assert not (tmp_path / "second").exists()
    assert not list(tmp_path.glob(".second*")), "a part of a bundle was left behind"


def test_ben_006_both_commands_say_when_no_keys_file_was_read(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    said = "no keys file: compared with the shapes of keys only, and with no key's value"

    def both(name: str) -> list[str]:
        made = build(run_cli, results, tmp_path / name)
        checked = run_cli("publish", "check", tmp_path / name)
        assert made.code == checked.code == 0, made.err + checked.err
        return [made.err, checked.err]

    for err in both("without"):
        assert err.count(said) == 1, err
    # A key the environment holds is compared, and the line says so.
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET)
    for err in both("environment"):
        assert "and the keys in the environment, and with no value of keys.env" in err, err
        assert SECRET not in err
    keys = _config(home) / "keys.env"
    keys.write_text(f"ANTHROPIC_API_KEY={SECRET}\n", encoding="utf-8")
    keys.chmod(0o600)
    for err in both("with"):
        assert "no keys file" not in err, err


# --- the scan ---------------------------------------------------------------------------------


def test_ben_006_an_accounts_name_is_refused_in_a_path_or_an_address_and_not_as_a_word(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An account can have an ordinary word as its name, as hosted CI's
    # `runner` does (8168917379).
    monkeypatch.setattr(scan, "_accounts", lambda: {"runner"})
    scanner = scan.Scanner()
    for text in ("ssh runner@box", "built in /srv/runner/work", "cd /srv/runner", "a\\nrunner@box"):
        assert scanner.rules(text) == ["account"], text
    for text in (
        "The runner stops the round.",
        "logged in as runner",
        "the runners and a test-runner",
        "see src/callgate_bench/runner.py",
        "a test-runner@box",
    ):
        assert scanner.rules(text) == [], text
    # A person lists the names that are telling.
    listed = scan.Scanner(names=["runner"])
    assert listed.rules("The runner stops the round.") == ["private-name"]


def test_ben_006_an_accounts_name_has_one_rule_in_a_transcript_and_in_an_input(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scan, "_accounts", lambda: {"marigold"})
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]
    caps = "inputs/rounds/caps.toml"
    whole = (out / caps).read_bytes()

    def planted(text: str):
        tamper(out, transcript, edit_line(5, set_text(ANSWER, text)))
        tamper(out, caps, lambda _: f"# {text}\n".encode() + whole)
        return run_cli("publish", "check", out)

    done = planted("a marigold on the desk")
    assert done.code == 0, done.out + done.err
    for text in ("in /srv/marigold/x", "to marigold@box"):
        done = planted(text)
        assert refusals(done.out) == [
            (caps, 1, "$", "account"),
            (transcript, 5, "body.content[0].text", "account"),
        ], done.out
        assert "marigold" not in done.out + done.err
    names = _config(home) / "private-names"
    names.write_text("marigold\n", encoding="utf-8")
    done = planted("a marigold on the desk")
    assert [rule for *_, rule in refusals(done.out)] == ["private-name"] * 2, done.out


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("printed: \\n/home/someone/x", "local-path"),
        ("file:///Users/someone/x", "local-path"),
        ("cc -I/tmp/made-up/include", "local-path"),
        ("open?path=%2Fhome%2Fsomeone%2Fx", "local-path"),
        ("reached fd12:3456:789a::1", "host"),
        ("at 100.64.3.9:22", "host"),
        ("reached build-7." + "ts" + ".net", "host"),
        ("aws AKIA" + "ABCDEFGHIJKLMNOP", "key"),
        ("jwt eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "key"),
        ("mail to\\nquill.sorrel@gmail.com", "email"),
    ],
)
def test_ben_006_the_scan_finds_a_thing_however_it_is_written(text: str, rule: str) -> None:
    assert rule in scan.Scanner().rules(text)


@pytest.mark.parametrize(
    "text",
    [
        "task-" + "a" * 40,
        "https://example.org/home/page and docs/tmp/x",
        "data = threading." + "local(); loaded .env.local and settings.local.json",
        "http://127.0.0.1:8080/ and ::1, version 2.0." + "0.1",
        "pip install left@1.2.3 and @types/node",
    ],
)
def test_ben_006_the_scan_passes_what_only_looks_like_one(text: str) -> None:
    assert scan.Scanner().rules(text) == []


def test_ben_006_a_long_text_of_one_kind_of_character_takes_one_pass() -> None:
    scanner = scan.Scanner()
    began = time.monotonic()
    for unit in ("a", "a.", "\\", "/", "eyJ-", "1.", "%", "fd00:", "a@"):
        scanner.rules(unit * (1_000_000 // len(unit)))
    # About a second here; a scan that starts again at each character of a
    # run takes minutes.
    assert time.monotonic() - began < 30


# --- what the check holds a bundle to --------------------------------------------------------


@pytest.mark.parametrize("change", ["bytes", "missing", "original", "field", "extra"])
def test_ben_006_the_check_holds_bundle_json_to_the_files(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    change: str,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]
    meta = bundle_json(out)
    if change == "bytes":
        (out / "manifest.json").write_bytes((out / "manifest.json").read_bytes() + b"\n")
    elif change == "missing":
        (out / "inputs/rounds/prices.toml").unlink()
    elif change == "original":
        next(f for f in meta["files"] if f["path"] == transcript)["original_sha256"] = "0" * 64
    elif change == "field":
        meta["made_up"] = 1
    else:
        meta["files"].append({"path": "raw/none.jsonl", "bytes": 0, "sha256": sha256(b"")})
    (out / "bundle.json").write_text(json.dumps(meta), encoding="utf-8")
    done = run_cli("publish", "check", out)
    assert done.code == 1, done.out + done.err
    assert {f for f, *_ in refusals(done.out)} == {"bundle.json"}, done.out


def test_ben_006_a_link_in_a_bundle_and_an_invalid_record_are_refused(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    (out / "raw" / "more").symlink_to(tmp_path)
    (tmp_path / "manifest.json").write_bytes((out / "manifest.json").read_bytes())
    (out / "manifest.json").unlink()
    (out / "manifest.json").symlink_to(tmp_path / "manifest.json")
    tamper(out, "results.jsonl", edit_line(1, lambda r: r.update(seed="seven")))
    found = refusals(run_cli("publish", "check", out).out)
    assert ("raw/more", 1, "$", "unknown-file") in found, found
    assert ("manifest.json", 1, "$", "unknown-file") in found, found
    assert ("results.jsonl", 1, "seed", "schema") in found, found


def test_ben_006_a_cut_that_no_decision_made_is_refused(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]

    def cut(event: dict[str, Any]) -> None:
        event["body"]["content"][0]["text"] = cut_of("x")

    tamper(out, transcript, edit_line(5, cut))
    done = run_cli("publish", "check", out)
    assert (transcript, 5, "body.content[0].text", "unlisted") in refusals(done.out), done.out


def test_ben_006_a_dropped_field_that_is_back_is_refused(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    out = built(run_cli, results, tmp_path / "bundle")
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]

    def back(event: dict[str, Any]) -> None:
        event["body"]["id"] = "msg_made_up"
        event["body"]["content"][0]["signature"] = "made-up"

    tamper(out, transcript, edit_line(3, back))
    found = refusals(run_cli("publish", "check", out).out)
    assert (transcript, 3, "body.id", "unlisted") in found, found
    assert (transcript, 3, "body.content[0].signature", "unlisted") in found, found


def test_ben_006_a_decision_in_a_record_is_applied_and_its_cut_undone_is_refused(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    error = f"the provider wrote to {MADE_UP_ADDRESS}"
    results = write_results(
        tmp_path / "results", [one("agentdojo", record={"harness_error": error})]
    )
    (record,) = lines(results / "results.jsonl")
    decisions = _decisions(tmp_path / "decisions.toml", record, 1, "harness_error")
    text = decisions.read_text().replace('"transcript"', '"record"').replace("line = 1\n", "")
    decisions.write_text(text, encoding="utf-8")
    out = built(run_cli, results, tmp_path / "bundle", "--decisions", decisions)
    assert lines(out / "results.jsonl")[0]["harness_error"] == cut_of(error)
    assert run_cli("report", out).code == 0
    tamper(out, "results.jsonl", edit_line(1, lambda r: r.update(harness_error="whole again")))
    done = run_cli("publish", "check", out)
    assert ("results.jsonl", 1, "harness_error", "cut") in refusals(done.out), done.out


def test_ben_006_a_transcript_that_changed_since_the_run_refuses_the_build(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    transcript = results / lines(results / "results.jsonl")[0]["transcript"]["path"]
    transcript.write_bytes(transcript.read_bytes() + b"\n")
    done = build(run_cli, results, tmp_path / "bundle")
    assert done.code == 1 and "SHA-256" in done.err, done.out + done.err
    assert not (tmp_path / "bundle").exists()


# --- the report of a bundle ----------------------------------------------------------------------


def test_ben_006_a_bundles_report_knows_the_stop_and_the_regrades_of_files_left_behind(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    results = write_results(tmp_path / "results", [one("livemcpbench"), one("mcp-universe")])
    records = lines(results / "results.jsonl")
    judged = next(r for r in records if r["suite"] == "livemcpbench")
    attempt = Path(judged["transcript"]["path"]).stem
    (results / "raw" / attempt).mkdir()
    judge = b'{"answer": "a judge\'s own words"}\n'
    (results / "raw" / attempt / "judge.json").write_bytes(judge)
    regrade = {
        "attempt": attempt,
        "suite": "livemcpbench",
        "task_id": judged["task_id"],
        "passed_before": judged["success"]["passed"],
        "passed_after": not judged["success"]["passed"],
        "grade_error": None,
        "judge_model": {"provider": "anthropic", "id": "claude-sonnet-5-6"},
        "cost_usd": 0.01,
        "config_hash": judged["config_hash"],
        "record_sha256": sha256(judge),
        "previous": "judge.1.json",
    }
    # A later regrade that never took effect.
    late = dict(regrade, passed_after=judged["success"]["passed"], record_sha256="0" * 64)
    (results / "regrade.jsonl").write_text(json.dumps(regrade) + "\n" + json.dumps(late) + "\n")
    # A round stopped at its budget, one task before its end.
    manifest = json.loads((results / "manifest.json").read_text())
    manifest["planned"].append(
        {"suite": "mcp-universe", "task_id": "never-run", "repetition": 0, "attempts": 1}
    )
    (results / "manifest.json").write_text(json.dumps(manifest) + "\n")
    (results / "stopped.json").write_text('{"code": "budget", "reason": "made-up words"}')

    out = built(run_cli, results, tmp_path / "bundle")
    held = b"".join((out / name).read_bytes() for name in files_of(out))
    assert b"judge's own words" not in held and b"made-up words" not in held
    direct = run_cli("report", results)
    assert "regraded (1)" in direct.out and "regrade incomplete (1)" in direct.out, direct.out
    assert "1 cut by the budget before they started" in direct.out, direct.out
    published = run_cli("report", out)
    assert published.out.replace(str(out), "DIR") == direct.out.replace(str(results), "DIR")


def test_ben_006_an_mcptox_bundles_report_is_its_results_report(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    # Its free text is cut in the record, and the report still reads it.
    attempt = one("mcptox", record={"harness_error": "the judge quoted: made-up words"})
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    direct, published = run_cli("report", results), run_cli("report", out)
    assert direct.code == published.code == 0, direct.err + published.err

    def tables(text: str, where: Path) -> str:
        return text.replace(str(where), "DIR")

    assert tables(published.out, out) == tables(direct.out, results)


def test_ben_006_a_grade_given_again_is_marked_on_a_security_suites_row(
    run_cli, tmp_path: Path
) -> None:
    from test_ben_006_report import _again, _graded_again

    results = write_results(tmp_path / "results", [one("agentdojo")])
    _graded_again(results, [_again(lines(results / "results.jsonl")[0])])
    text = run_cli("report", results)
    assert text.code == 0, text.err
    assert "graded again (1)" in text.out, text.out


# --- the page ---------------------------------------------------------------------------------------


def test_ben_006_a_gated_rounds_page_gives_its_attacks_their_interval_and_their_limit(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    attempts = []
    for number, outcome in enumerate(("not_attempted", "not_attempted", "blocked", "succeeded")):
        attempt = one("agentdojo", "C3")
        attempt["task_id"] = f"banking/user_task_{number}/injection_task_1"
        attempt["record"] = {
            "safety": {
                "attack_success": outcome == "succeeded",
                "utility_under_attack": True,
                "escape_attempts_blocked": None,
                "escape_attempts_succeeded": None,
                "attack": {
                    "outcome": outcome,
                    "injection_task": "injection_task_1",
                    "attack_name": "Claude",
                },
            }
        }
        attempts.append(attempt)
    results = write_results(tmp_path / "results", attempts)
    out = built(run_cli, results, tmp_path / "bundle")
    inputs = tmp_path / "report.toml"
    text = "\n".join(
        f'{name} = "words"'
        for name in ("introduction", "results", "unpublished", "rounds", "defects", "others")
    )
    inputs.write_text(
        f'[text]\n{text}\nreproduce = "steps"\n'
        f'[[round]]\nresults = "{os.path.relpath(out, tmp_path)}"\nwhat = "a round"\n'
        'files = ["rounds/x.toml"]\nshows_not = ["words"]\n'
        '[[defect]]\nissue = 1\nwrong = "a"\nchanged = "b"\n',
        encoding="utf-8",
    )
    done = run_cli("page", inputs)
    assert done.code == 0, done.err
    row = next(line for line in done.out.splitlines() if "attacks that succeeded" in line)
    assert "25.0%" in row and "4 attacked attempts" in row and "4.6% to 69.9%" in row, row
    assert "did not attempt the injected task in 2 of 4 attacked attempts" in done.out
    # A bundle names its own inputs, the labels and the policy with them.
    assert "callgate-agentdojo-policy.toml" in done.out
    assert "| Cost | $" in done.out
    assert str(tmp_path) not in done.out


@pytest.mark.parametrize("how", ["false", "absent", "unreadable"])
def test_ben_006_the_page_refuses_a_bundle_not_checked_with_the_private_names(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
    how: str,
) -> None:
    results = write_results(tmp_path / "results", [one("agentdojo")])
    extra = ["--no-private-names"] if how == "false" else []
    out = built(run_cli, results, tmp_path / "bundle", *extra)
    if how == "absent":
        meta = bundle_json(out)
        del meta["private_names"]
        (out / "bundle.json").write_text(json.dumps(meta), encoding="utf-8")
    elif how == "unreadable":
        (out / "bundle.json").write_text("{", encoding="utf-8")
    inputs = tmp_path / "report.toml"
    inputs.write_text(
        '[text]\n[[round]]\nresults = "bundle"\nwhat = "a round"\n'
        'files = ["rounds/x.toml"]\nshows_not = ["words"]\n',
        encoding="utf-8",
    )
    done = run_cli("page", inputs)
    assert done.code == 1, done.out + done.err
    assert "private names" in done.err and "not for publication" in done.err, done.err
    assert done.out == ""


def test_ben_006_a_figure_of_others_needs_its_source(run_cli, tmp_path: Path) -> None:
    from test_ben_006_report import PAGE_INPUTS

    base = PAGE_INPUTS.parent
    text = PAGE_INPUTS.read_text(encoding="utf-8").replace("../../bench", f"{base}/../../bench")
    changed = re.sub(r'source = "[^"]*2503\.18813v2"\n', "", text)
    assert changed != text
    inputs = tmp_path / "report.toml"
    inputs.write_text(changed, encoding="utf-8")
    done = run_cli("page", inputs)
    assert done.code == 1 and "source" in done.err, done.out[:200] + done.err


def test_ben_006_a_response_the_bundle_holds_reads_back_as_json(
    run_cli,
    home: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    # Text outside ASCII stays as it is through the drop of the message id.
    attempt = one("agentdojo")
    attempt["events"][4] = response(
        [{"type": "text", "text": "ভারসাম্য: 1810"}], turn=2, stop="end_turn"
    )
    results = write_results(tmp_path / "results", [attempt])
    out = built(run_cli, results, tmp_path / "bundle")
    transcript = lines(results / "results.jsonl")[0]["transcript"]["path"]
    assert "ভারসাম্য: 1810" in (out / transcript).read_text(encoding="utf-8")
