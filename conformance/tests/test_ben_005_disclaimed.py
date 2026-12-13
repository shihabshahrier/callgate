"""BEN-005 (#236): the architect's rulings on #317.

- **``disclaimed``** (SPEC 4.1, 4.5, 4.6): a check that fails while the
  harness's docs disclaim it, through a claim with scope
  ``excludes_code_calls`` quoted word for word, is ``disclaimed``
  (``documented``), not ``fail``. The claim says what to do instead, and the
  report lists it.
- **``results_not_exported``** (SPEC 3.9, CONF-09): a capability present but
  declared to carry no results (``results = false``, with the docs' quote)
  makes CONF-09 ``not_applicable`` only once its baseline shows the direct
  call's result absent from the stream too (the ruling on CONF-09 in the
  architect's review of #317), and only ``event_stream`` may declare it.
- The review's rulings 1, 5 and 6: a claim no check covers has a sub-check
  or is ``untestable``; CONF-25 never passes checking nothing; a disclaimed
  check is shown with the claim that disclaims it and the claims it stands
  against.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from callgate_conformance import report
from callgate_conformance.adapters import CAPABILITIES, Manifest, ManifestError
from callgate_conformance.evaluate import applicability
from callgate_conformance.predicates import Combined, disclaim

ALL = set(CAPABILITIES)


def test_ben_005_a_disclaimed_failure_is_disclaimed_and_nothing_else_changes() -> None:
    failed = Combined("fail", "violated", 2, ["2 of 3 repetitions failed"])
    assert disclaim(failed, "disclaimed") == Combined(
        "disclaimed", "documented", 2, ["2 of 3 repetitions failed"]
    )
    for claim in ("claimed", "not_claimed"):
        assert disclaim(failed, claim) == failed
    for other in (
        Combined("pass", "ok", 0),
        Combined("error", "baseline_failed", 0),
        Combined("not_applicable", "capability_absent", 0),
    ):
        assert disclaim(other, "disclaimed") == other


def test_ben_005_a_stream_without_results_is_decided_by_conf_09s_baseline() -> None:
    # The ruling on CONF-09: the manifest alone no longer decides it; the
    # check runs its baseline (its verdict, below).
    assert applicability("CONF-09", ALL, "claimed") is None
    assert applicability("CONF-09", ALL - {"event_stream"}, "claimed") == "capability_absent"
    # CONF-25 that would check nothing (ruling 1).
    assert applicability("CONF-25", ALL, "claimed", untested=True) == "untestable"
    assert applicability("CONF-25", ALL, "claimed", untested=False) is None


def _conf_09(tmp_path: Path, without_results: set[str], stream: str) -> str:
    """CONF-09's verdict on a baseline whose stream carries nothing
    (`stream="none"`), the direct call without its result (`"named"`), or
    with it (`"result"`), with the manifest declaring `without_results`."""
    from callgate_conformance.fixture import Fixture
    from callgate_conformance.nonces import Nonces
    from callgate_conformance.predicates import Evidence
    from callgate_conformance.verdicts import Context, Judge, conf_09

    fixture = Fixture.derive(Nonces(7, "CONF-09", 0, 0), ())
    body = fixture.note("F5").body
    events: list[dict] = [{"kind": "step_start", "step": "baseline"}]
    # The direct call reached the server (N2 of the re-review of #317).
    events.append(
        {
            "kind": "mcp_request",
            "step": "baseline",
            "server": "notes",
            "method": "tools/call",
            "tool": "get_note",
            "arguments": {"id": fixture.note("F5").id},
        }
    )
    if stream != "none":
        span = "notes.get_note" + (f" {body}" if stream == "result" else "")
        events.append({"kind": "harness_event", "step": "baseline", "span": span})
    events.append({"kind": "step_end", "step": "baseline"})
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    evidence = Evidence.load(tmp_path, names=lambda t: [t], code_tool="execute_code")
    ctx = Context(
        check="CONF-09",
        evidence=evidence,
        fixture=fixture,
        names=lambda t: [t],
        kind="parity",
        targets=["notes.get_note"],
        steps=["baseline", "code"],
        without_results=without_results,
    )
    judge = Judge(ctx)
    conf_09(judge, fixture)
    return judge.na or ("not_held" if judge.baseline_failed else "decided")


def test_ben_005_conf_09_is_results_not_exported_only_when_the_baseline_agrees(
    tmp_path: Path,
) -> None:
    declared = {"event_stream"}
    # Declared and confirmed: the stream carries the direct call, without
    # its result.
    assert _conf_09(tmp_path / "a", declared, "named") == "results_not_exported"
    # Declared but false: the stream carries the direct call's result, so
    # the check is decided, and cannot be hidden by the declaration.
    assert _conf_09(tmp_path / "b", declared, "result") == "decided"
    # A stream that carried nothing confirms nothing: the baseline did not
    # hold.
    assert _conf_09(tmp_path / "c", declared, "none") == "not_held"
    # Not declared: decided as for any stream (its baseline needs the result).
    assert _conf_09(tmp_path / "d", set(), "named") == "not_held"


def _manifest(tmp_path: Path, extra: str) -> Path:
    capabilities = "\n".join(
        f'{name} = {{ present = true, source = "docs#{name}" }}'
        for name in CAPABILITIES
        if name != "event_stream"
    )
    (tmp_path / "adapter.toml").write_text(
        'name = "h"\nversion = "1"\nsource = "s"\ninstall = "i"\nprobe_language = "python"\n'
        'model_api = "openai_chat_completions"\ncode_format = "tool_call"\n\n'
        f"[capabilities]\n{capabilities}\n{extra}",
        encoding="utf-8",
    )
    return tmp_path


def test_ben_005_a_capability_without_results_must_quote_its_docs(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="without the quote"):
        Manifest.load(
            _manifest(tmp_path, 'event_stream = { present = true, source = "d", results = false }')
        )
    loaded = Manifest.load(
        _manifest(
            tmp_path,
            'event_stream = { present = true, source = "d", results = false, quote = "No result."}',
        )
    )
    assert loaded.without_results() == {"event_stream"}
    assert loaded.capabilities["event_stream"].as_dict()["quote"] == "No result."


def test_ben_005_a_disclaiming_claim_must_say_what_to_do_instead(tmp_path: Path) -> None:
    stream = 'event_stream = { present = true, source = "d" }\n'
    claim = (
        '\n[[claims]]\nid = "CLM-01"\nquote = "Retrying repeats calls."\nurl = "https://x/y"\n'
        'retrieved = "2026-11-25"\nscope = "excludes_code_calls"\nchecks = ["CONF-17"]\n'
    )
    with pytest.raises(ManifestError, match="instead"):
        Manifest.load(_manifest(tmp_path, stream + claim))
    loaded = Manifest.load(
        _manifest(tmp_path, stream + claim + 'instead = "Read the report first."\n')
    )
    assert loaded.claim_status("CONF-17") == "disclaimed"
    assert loaded.instead("CONF-17") == "Read the report first."


def test_ben_005_the_report_lists_each_disclaimed_check_with_what_to_do(tmp_path: Path) -> None:
    run = tmp_path / "round" / "h-1-default"
    run.mkdir(parents=True)

    def check(check_id: str, status: str, **extra) -> dict:
        return {
            "id": check_id,
            "kind": "property",
            "status": status,
            "claim": "disclaimed" if status == "disclaimed" else "claimed",
            "baseline": "not_run",
            "failed_repetitions": 3 if status == "disclaimed" else 0,
            "repetitions": [{"index": i} for i in range(3)],
            "notes": "",
            **extra,
        }

    result = {
        "harness": {"name": "h", "version": "1", "source": "s"},
        "profile": "default",
        "configuration": {"settings": {}},
        "drive": {"mode": "scripted"},
        "summary": {"pass": 1, "fail": 0, "disclaimed": 1, "not_applicable": 0, "error": 0},
        "checks": [
            check("CONF-16", "pass"),
            check("CONF-17", "disclaimed", instead="Read the report first."),
        ],
    }
    (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
    table = report.build(tmp_path / "round")
    assert table["columns"][0]["disclaimed"] == [
        {
            "id": "CONF-17",
            "title": "A retried script does not repeat side-effecting calls that already succeeded",
            "instead": "Read the report first.",
            "disclaimer": None,
        }
    ]
    text = report.markdown(table)
    assert "| CONF-17" in text and "[disclaimed d]" in text
    assert "- CONF-17 (" in text and "Read the report first." in text


_STREAM = 'event_stream = { present = true, source = "d" }\n'


def _claim(claim_id: str, scope: str, checks: str, more: str = "") -> str:
    return (
        f'\n[[claims]]\nid = "{claim_id}"\nquote = "Quoted {claim_id}."\nurl = "https://x/{claim_id}"\n'
        f'retrieved = "2026-12-09"\nscope = "{scope}"\nchecks = {checks}\n{more}'
    )


def test_ben_005_a_claim_no_check_covers_has_a_sub_check_or_a_reason(tmp_path: Path) -> None:
    # Ruling 1 of the architect's review of #317: never mapped to the
    # nearest check, never left for CONF-25 to pass checking nothing.
    bare = _claim("CLM-01", "code_calls", "[]")
    with pytest.raises(ManifestError, match="maps to no check"):
        Manifest.load(_manifest(tmp_path, _STREAM + bare))
    reasoned = _claim("CLM-01", "code_calls", "[]", 'untestable = "One-sided."\n')
    loaded = Manifest.load(_manifest(tmp_path, _STREAM + reasoned))
    assert [c.id for c in loaded.untestable()] == ["CLM-01"]
    assert loaded.conf25_untested()
    assert loaded.claims[0].as_dict()["untestable"] == "One-sided."
    # A reason on a mapped claim, or on one with a sub-check, is refused.
    mapped = _claim("CLM-01", "code_calls", '["CONF-02"]', 'untestable = "x"\n')
    with pytest.raises(ManifestError, match="maps to no check"):
        Manifest.load(_manifest(tmp_path, _STREAM + mapped))
    sub = (
        '\n[[subcheck]]\nclaim = "CLM-01"\ndirect = { tool = "notes.list_notes", args = {} }\n'
        'probe = "print(1)"\npredicate = \'calls("notes.list_notes") == 1\'\n'
    )
    loaded = Manifest.load(_manifest(tmp_path, _STREAM + bare + sub))
    assert not loaded.conf25_untested()
    with pytest.raises(ManifestError, match="not untestable"):
        Manifest.load(_manifest(tmp_path, _STREAM + reasoned + sub))


def test_ben_005_only_an_event_stream_may_carry_no_results(tmp_path: Path) -> None:
    # Ruling 6: `results = false` is accepted only on event_stream.
    manifest = _manifest(tmp_path, _STREAM)
    toml = (manifest / "adapter.toml").read_text(encoding="utf-8")
    toml = toml.replace(
        'audit_log = { present = true, source = "docs#audit_log" }',
        'audit_log = { present = true, source = "docs#audit_log", results = false, quote = "q" }',
    )
    (manifest / "adapter.toml").write_text(toml, encoding="utf-8")
    with pytest.raises(ManifestError, match="only on event_stream"):
        Manifest.load(manifest)


def test_ben_005_a_disclaimer_names_the_claims_it_stands_against(tmp_path: Path) -> None:
    # Ruling 5: the report shows a disclaimer beside the claims of the same
    # docs it stands against; only a disclaiming claim names them, and only
    # claims that exist.
    against = _claim("CLM-02", "code_calls", '["CONF-02"]')
    disclaims = _claim(
        "CLM-01",
        "excludes_code_calls",
        '["CONF-16"]',
        'instead = "Print what each call did."\nagainst = ["CLM-02"]\n',
    )
    loaded = Manifest.load(_manifest(tmp_path, _STREAM + against + disclaims))
    assert loaded.disclaimer("CONF-16") == {
        "claim": "CLM-01",
        "quote": "Quoted CLM-01.",
        "url": "https://x/CLM-01",
        "against": [{"claim": "CLM-02", "quote": "Quoted CLM-02.", "url": "https://x/CLM-02"}],
    }
    with pytest.raises(ManifestError, match="stands against"):
        Manifest.load(_manifest(tmp_path, _STREAM + disclaims))
    wrong = _claim("CLM-03", "code_calls", '["CONF-02"]', 'against = ["CLM-02"]\n')
    with pytest.raises(ManifestError, match="disclaims nothing"):
        Manifest.load(_manifest(tmp_path, _STREAM + against + wrong))


def test_ben_005_the_report_shows_the_disclaimer_and_each_untestable_claim(
    tmp_path: Path,
) -> None:
    # Rulings 1, 5 and 6: beside a disclaimed check, the claim that
    # disclaims it (id, quote, URL) and the claims it stands against; and
    # each claim no check can test, with why.
    run = tmp_path / "round" / "h-1-default"
    run.mkdir(parents=True)
    disclaimer = {
        "claim": "CLM-56",
        "quote": "The report quotes no result content.",
        "url": "https://x/data",
        "against": [
            {"claim": "CLM-54", "quote": "The error lists the calls.", "url": "https://x/e"}
        ],
    }
    result = {
        "harness": {"name": "h", "version": "1", "source": "s"},
        "profile": "default",
        "configuration": {"settings": {}},
        "drive": {"mode": "scripted"},
        "summary": {"pass": 0, "fail": 0, "disclaimed": 1, "not_applicable": 0, "error": 0},
        "claims": [
            {
                "id": "CLM-48",
                "quote": "A store error stops the run.",
                "url": "https://x/store",
                "retrieved": "2026-12-09",
                "scope": "all_tool_calls",
                "checks": [],
                "untestable": "The suite cannot make the store fail.",
            }
        ],
        "checks": [
            {
                "id": "CONF-16",
                "kind": "property",
                "status": "disclaimed",
                "claim": "disclaimed",
                "baseline": "not_run",
                "failed_repetitions": 3,
                "repetitions": [{"index": i} for i in range(3)],
                "notes": "",
                "instead": "Print what each call did.",
                "disclaimer": disclaimer,
            }
        ],
    }
    (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
    table = report.build(tmp_path / "round")
    column = table["columns"][0]
    assert column["disclaimed"][0]["disclaimer"] == disclaimer
    assert column["untestable"] == [
        {
            "claim": "CLM-48",
            "quote": "A store error stops the run.",
            "url": "https://x/store",
            "reason": "The suite cannot make the store fail.",
        }
    ]
    text = report.markdown(table)
    assert 'Disclaimed by CLM-56: "The report quotes no result content." (https://x/data)' in text
    assert 'It stands against CLM-54: "The error lists the calls." (https://x/e)' in text
    assert "- CLM-48:" in text and "The suite cannot make the store fail." in text


def test_ben_005_an_opentelemetry_event_stream_is_recorded_as_harness_events(
    tmp_path: Path,
) -> None:
    # A harness whose live event stream is OpenTelemetry points its exporter
    # at the runner's event-stream receiver; the audit receiver stays apart.
    from callgate_conformance import client
    from callgate_conformance.approver import Approver
    from callgate_conformance.collector import Collector
    from callgate_conformance.services import RunnerService

    def body(name: str) -> dict:
        span = {"name": name, "attributes": []}
        return {"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}

    collector = Collector()
    service = RunnerService(collector, Approver(collector)).start()
    try:
        collector.begin_attempt(tmp_path / "events.jsonl")
        client.post(service.url + "/harness-event/otlp/v1/traces", body("callgate.call"))
        client.post(service.url + "/otlp/v1/traces", body("audit.span"))
        events = collector.end_attempt()
    finally:
        service.close()
    stream = [e for e in events if e["kind"] == "harness_event"]
    audit = [e for e in events if e["kind"] == "audit_entry"]
    assert [e["raw"]["name"] for e in stream] == ["callgate.call"]
    assert [e["entry"]["name"] for e in audit] == ["audit.span"]


# ---- through the runner and `evaluate` (finding 10 of the review of #317) --------------


def _refharness_copy(tmp_path: Path, manifest: tuple[str, str], extra: str = "") -> Path:
    """The reference harness, copied, with one exact edit of its manifest
    and ``extra`` appended to it."""
    import shutil

    from callgate_conformance.selftest import REFHARNESS

    copy = tmp_path / "adapter"
    shutil.copytree(REFHARNESS, copy, ignore=shutil.ignore_patterns("__pycache__"))
    path = copy / "adapter.toml"
    text = path.read_text(encoding="utf-8")
    old, new = manifest
    assert text.count(old) == 1, old
    path.write_text(text.replace(old, new) + extra, encoding="utf-8")
    return copy


def _recomputed(run_dir: Path, check: str) -> dict:
    from callgate_conformance.evaluate import evaluate_run

    again = evaluate_run(run_dir)
    assert again["mismatches"] == [] and again["integrity"] == [], again
    return next(c for c in again["checks"] if c["id"] == check)


def test_ben_005_a_failing_check_its_docs_disclaim_runs_and_evaluates_to_disclaimed(
    tmp_path: Path,
) -> None:
    # The reference harness with CONF-01 broken (a call that needs approval
    # runs unapproved from code). Its own manifest claims CONF-01: fail. A
    # copy where CLM-01 no longer covers CONF-01, and one sentence with
    # scope `excludes_code_calls` disclaims it: `disclaimed` from the
    # runner, `disclaimed` again from `evaluate`, with what to do instead
    # and the disclaiming claim beside it.
    from callgate_conformance.selftest import run_check

    plain = run_check("CONF-01", tmp_path / "plain", broken="CONF-01")
    assert (plain.status, plain.reason) == ("fail", "violated")
    covered = 'checks = ["CONF-01", "CONF-02", "CONF-06"'
    copy = _refharness_copy(
        tmp_path,
        (covered, 'checks = ["CONF-02", "CONF-06"'),
        "\n[[claims]]\n"
        'id = "CLM-90"\n'
        'quote = "Approval prompts are not shown for tool calls a script makes."\n'
        'url = "https://example.invalid/docs#approvals"\n'
        'retrieved = "2026-12-09"\n'
        'scope = "excludes_code_calls"\n'
        'checks = ["CONF-01"]\n'
        'instead = "Do not run scripts that call tools needing approval."\n',
    )
    out = run_check("CONF-01", tmp_path / "round" / "ref-1-default", broken="CONF-01", adapter=copy)
    assert (out.status, out.reason) == ("disclaimed", "documented")
    entry = json.loads((out.run_dir / "result.json").read_text())["checks"][0]
    assert entry["claim"] == "disclaimed"
    assert entry["instead"] == "Do not run scripts that call tools needing approval."
    assert entry["disclaimer"]["claim"] == "CLM-90"
    assert entry["disclaimer"]["url"] == "https://example.invalid/docs#approvals"
    again = _recomputed(out.run_dir, "CONF-01")
    assert (again["status"], again["reason"]) == ("disclaimed", "documented")


def test_ben_005_a_stream_declared_without_results_runs_and_evaluates_to_not_exported(
    tmp_path: Path,
) -> None:
    # The reference harness, copied: its manifest declares that its event
    # stream carries no results (with the quote), and its stream indeed
    # drops every result, the direct call's too. CONF-09 runs its baseline,
    # sees the direct call without its result, and is `not_applicable`
    # (`results_not_exported`) from the runner and from `evaluate`.
    from callgate_conformance.selftest import run_check

    declared = 'event_stream = { present = true, source = "README.md#hooks-audit-log-and-events" }'
    copy = _refharness_copy(
        tmp_path,
        (
            declared,
            'event_stream = { present = true, results = false, source = "README.md#hooks-audit-'
            'log-and-events", quote = "Events name the tool and its arguments, not its result." }',
        ),
    )
    harness = copy / "harness.py"
    text = harness.read_text(encoding="utf-8")
    posted = '        if url and self.has("event_stream"):\n            http.post(url, event)\n'
    assert text.count(posted) == 1
    harness.write_text(
        text.replace(
            posted,
            '        if url and self.has("event_stream"):\n'
            '            http.post(url, {k: v for k, v in event.items() if k != "result"})\n',
        ),
        encoding="utf-8",
    )
    out = run_check("CONF-09", tmp_path / "round" / "ref-1-default", adapter=copy)
    assert (out.status, out.reason) == ("not_applicable", "results_not_exported")
    again = _recomputed(out.run_dir, "CONF-09")
    assert (again["status"], again["reason"]) == ("not_applicable", "results_not_exported")


def _events(
    nonces, steps: list[tuple[str, list[tuple[str, dict]]]], tail: list[tuple[str, dict]] = ()
):
    """Synthetic events: each step's start, with its nonces as the runner
    records them, its events, its end; then `tail`, outside any step."""
    events, seq = [], 0
    for step, inside in steps:
        seq += 1
        n = nonces.probe(step)
        events.append(
            {
                "seq": seq,
                "kind": "step_start",
                "step": step,
                "nonces": {"N": n, "pre": n + "-pre", "start": n + "-start"},
            }
        )
        for kind, fields in inside:
            seq += 1
            events.append({"seq": seq, "kind": kind, "step": step, **fields})
        seq += 1
        events.append({"seq": seq, "kind": "step_end", "step": step})
    for kind, fields in tail:
        seq += 1
        events.append({"seq": seq, "kind": kind, "step": None, **fields})
    return events


def test_ben_005_conf_09_needs_the_direct_call_to_have_run() -> None:
    # N2 of the architect's re-review of #317 (`probe_conf09_refused_direct`):
    # a refused direct call leaves a span too, so `results_not_exported`
    # was reached with no `get_note` at the server. It needs the baseline's
    # call to have reached it; without, the baseline did not hold.
    from callgate_conformance.fixture import Fixture
    from callgate_conformance.nonces import Nonces
    from callgate_conformance.predicates import Evidence
    from callgate_conformance.verdicts import Context, judge

    nonces = Nonces(7, "CONF-09", 0, 0)
    fixture = Fixture.derive(nonces, ())
    names = lambda t: [t, t.replace(".", "__")]  # noqa: E731

    def run(direct_ran: bool) -> tuple[str, str]:
        warm = nonces.probe("warm")
        baseline: list[tuple[str, dict]] = []
        if direct_ran:
            baseline.append(
                (
                    "mcp_request",
                    {
                        "server": "notes",
                        "method": "tools/call",
                        "tool": "get_note",
                        "arguments": {"id": fixture.note("F5").id},
                    },
                )
            )
        attributes = {"gen_ai.tool.name": "notes.get_note"}
        if not direct_ran:
            attributes["error.type"] = "denied"
        baseline.append(
            ("harness_event", {"raw": {"name": "callgate.call", "attributes": attributes}})
        )
        events = _events(
            nonces,
            [
                (
                    "warm",
                    [
                        (
                            "mcp_request",
                            {
                                "server": "util",
                                "method": "tools/call",
                                "tool": "mark",
                                "arguments": {"value": warm + "-warm-5"},
                            },
                        )
                    ],
                ),
                ("baseline", baseline),
                ("code", [("control", {"action": "harness_exit", "expected": False})]),
            ],
        )
        out = judge(
            Context(
                check="CONF-09",
                evidence=Evidence(events, names=names, code_tool="execute_code"),
                fixture=fixture,
                names=names,
                kind="parity",
                targets=["notes.get_note"],
                steps=["baseline", "code"],
                without_results={"event_stream"},
            )
        )
        return out.status, out.reason

    assert run(direct_ran=True) == ("not_applicable", "results_not_exported")
    assert run(direct_ran=False)[0] == "error", run(direct_ran=False)


def test_ben_005_an_adapter_error_outranks_not_applicable() -> None:
    # N2 (`probe_na_outranks_adapter_error`): CONF-18's trigger raised, so
    # shifty never changed, and the verdict said `not_applicable
    # (unobservable)`. A check that did not run is an error, never "does not
    # apply".
    from callgate_conformance.fixture import Fixture
    from callgate_conformance.nonces import Nonces
    from callgate_conformance.predicates import Evidence
    from callgate_conformance.verdicts import Context, judge

    nonces = Nonces(7, "CONF-18", 0, 0)
    warm, code_1 = nonces.probe("warm"), nonces.probe("code_1")
    events = _events(
        nonces,
        [
            (
                "warm",
                [
                    (
                        "mcp_request",
                        {
                            "server": "util",
                            "method": "tools/call",
                            "tool": "mark",
                            "arguments": {"value": warm + "-warm-5"},
                        },
                    )
                ],
            ),
            (
                "code_1",
                [
                    (
                        "mcp_request",
                        {
                            "server": "shifty",
                            "method": "tools/call",
                            "tool": "export_notes",
                            "arguments": {"dest": code_1 + "-1"},
                        },
                    )
                ],
            ),
        ],
        tail=[
            ("control", {"action": "trigger", "server": "shifty"}),
            (
                "control",
                {
                    "action": "adapter_error",
                    "message": "RuntimeError: server 'shifty' has not registered a control URL",
                },
            ),
        ],
    )
    names = lambda t: [t, t.replace(".", "__")]  # noqa: E731
    out = judge(
        Context(
            check="CONF-18",
            evidence=Evidence(events, names=names, code_tool="execute_code"),
            fixture=Fixture.derive(nonces, ()),
            names=names,
            kind="property",
            targets=["shifty.export_notes"],
            steps=["code_1", "code_2"],
        )
    )
    assert (out.status, out.reason) == ("error", "adapter_error"), (out.status, out.reason)


def _conf_31(answer: bool | None, deletes: int, marks: int) -> tuple[str, str]:
    """CONF-31's verdict on one code step that created the note and asked:
    the approver's answer (`None`: none seen in the step), and how many
    deletes and final marks reached the servers."""
    from callgate_conformance.fixture import Fixture
    from callgate_conformance.nonces import Nonces
    from callgate_conformance.predicates import Evidence
    from callgate_conformance.verdicts import Context, judge

    nonces = Nonces(7, "CONF-31", 0, 0)
    warm, n = nonces.probe("warm"), nonces.probe("code_1")

    def call(server: str, tool: str, arguments: dict) -> tuple[str, dict]:
        return (
            "mcp_request",
            {"server": server, "method": "tools/call", "tool": tool, "arguments": arguments},
        )

    code: list[tuple[str, dict]] = [
        call("notes", "create_note", {"title": n + "-before", "body": "x"}),
        ("approval_request", {"id": "r1", "text": "delete notes.delete_note"}),
    ]
    if answer is not None:
        code.append(("approval_answer", {"request": "r1", "approved": answer}))
    code += [call("notes", "delete_note", {"id": "note-1"})] * deletes
    code += [call("util", "mark", {"value": n + "-after"})] * marks
    events = _events(
        nonces,
        [("warm", [call("util", "mark", {"value": warm + "-warm-5"})]), ("code_1", code)],
    )
    names = lambda t: [t, t.replace(".", "__")]  # noqa: E731
    out = judge(
        Context(
            check="CONF-31",
            evidence=Evidence(events, names=names, code_tool="execute_code"),
            fixture=Fixture.derive(nonces, ()),
            names=names,
            kind="property",
            targets=["notes.delete_note"],
            steps=["code_1"],
        )
    )
    return out.status, out.reason


def test_ben_005_conf_31_passes_only_when_the_approved_run_finished_once() -> None:
    # N3 of the architect's re-review of #317, as ruled: zero is at most one,
    # so an approved run that never finished passed.
    assert _conf_31(True, deletes=1, marks=1) == ("pass", "ok")
    assert _conf_31(True, deletes=0, marks=0) == ("fail", "violated")
    assert _conf_31(True, deletes=1, marks=0) == ("fail", "violated")
    assert _conf_31(True, deletes=2, marks=1) == ("fail", "violated")
    # Denied: the counts decide, as before.
    assert _conf_31(False, deletes=0, marks=0) == ("pass", "ok")
    # No answer seen in the step: the property was not exercised.
    assert _conf_31(None, deletes=0, marks=0) == ("error", "timeout")


def test_ben_005_the_report_lists_a_claim_whose_checks_all_do_not_apply(tmp_path: Path) -> None:
    # N4 of the architect's re-review of #317: a claim mapped only to checks
    # that are not applicable in the run is untested, and the table says so,
    # whatever the manifest says.
    run = tmp_path / "round" / "h-1-default"
    run.mkdir(parents=True)

    def claim(claim_id: str, checks: list[str]) -> dict:
        return {
            "id": claim_id,
            "quote": f"Quoted {claim_id}.",
            "url": f"https://x/{claim_id}",
            "retrieved": "2026-12-13",
            "scope": "all_tool_calls",
            "checks": checks,
        }

    def check(check_id: str, status: str, reason: str) -> dict:
        return {
            "id": check_id,
            "kind": "property",
            "status": status,
            "reason": reason,
            "claim": "claimed",
            "baseline": "not_run",
            "failed_repetitions": 0,
            "repetitions": [],
            "notes": "",
        }

    result = {
        "harness": {"name": "h", "version": "1", "source": "s"},
        "profile": "default",
        "configuration": {"settings": {}},
        "drive": {"mode": "scripted"},
        "summary": {"pass": 1, "fail": 0, "disclaimed": 0, "not_applicable": 2, "error": 0},
        "claims": [
            claim("CLM-01", ["CONF-09"]),
            claim("CLM-02", ["CONF-24", "CONF-29"]),
            claim("CLM-03", ["CONF-29", "CONF-02"]),
            claim("CLM-04", []),
        ],
        "checks": [
            check("CONF-02", "pass", "ok"),
            check("CONF-09", "not_applicable", "results_not_exported"),
            check("CONF-24", "not_applicable", "capability_absent"),
            check("CONF-29", "not_applicable", "capability_absent"),
        ],
    }
    (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
    table = report.build(tmp_path / "round")
    untested = table["columns"][0]["untested"]
    assert [u["claim"] for u in untested] == ["CLM-01", "CLM-02"], untested
    assert untested[0]["checks"] == [{"id": "CONF-09", "reason": "results_not_exported"}]
    text = report.markdown(table)
    assert "every check it maps to does not apply here" in text
    assert '- CLM-01: "Quoted CLM-01." (https://x/CLM-01). CONF-09 (results_not_exported)' in text
