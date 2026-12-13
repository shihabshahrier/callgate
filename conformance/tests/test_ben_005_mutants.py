"""BEN-005 (#236): the mutants of the architect's re-review of #317 (at
``83886a49``) that passed every test. Each test here fails under the mutant
it names (the re-review's ``mutants.py``).

- **Verdict logic.** V14: an attempt whose evidence cannot be read is
  ``pass``. V7: CONF-09 ``results_not_exported`` with no baseline run. V11:
  CONF-25 ignores a sub-check's baseline that did not hold. V3 and V4: the
  runner, or ``evaluate``, ignores ``untested``. V9: a ``not_applicable`` a
  verdict set no longer outranks a violation.
- **The first review's fixes.** V21 (finding 2): ``shifty`` forgets version 2
  on a restart. A8 (finding 3): CONF-30 no longer offers the model
  ``resume_run``. A4 (finding 7): CONF-11's canary is erased. A6 (finding
  8): CONF-27's ``bare`` and ``import`` go through ``tools``. V22 (finding
  9): a direct call skips the ``[direct]`` wrapper. A1: ``servers_deny`` is
  dropped. A2: the event stream goes to the audit receiver. A3: CONF-20's
  rule reads run taint only. A3's test reads the rule callgate is given;
  only a live run shows callgate acting on it, so CONF-20 stays in the
  phase's live table.
"""

from __future__ import annotations

import json
import shutil
import sys
import tomllib
import types
from pathlib import Path

import pytest
import test_ben_005_callgate_adapter as callgate_tests

from callgate_conformance import report, selftest
from callgate_conformance.adapters import Manifest, Setup, load_adapter
from callgate_conformance.agent import ModelClient
from callgate_conformance.approver import Approver
from callgate_conformance.collector import Collector
from callgate_conformance.evaluate import evaluate_attempt_safely, evaluate_run
from callgate_conformance.fixture import Fixture
from callgate_conformance.model import CodeTool, DirectWrapper, Script, ScriptedModel
from callgate_conformance.nonces import Nonces
from callgate_conformance.predicates import Evidence
from callgate_conformance.server import ConfServer
from callgate_conformance.services import RunnerService
from callgate_conformance.verdicts import Context, Judge, conf_09

ADAPTER = callgate_tests.ADAPTER


def _events(directory: Path, events: list[dict]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "events.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in events), encoding="utf-8"
    )
    return directory


# ---- verdict logic --------------------------------------------------------------------


@pytest.mark.parametrize(
    "written",
    [
        None,
        '{"kind": "step_start", "step": "baseline"}\n{"kind": "step_end", "step": \n',
        '["not", "an", "object"]\n',
    ],
    ids=["missing", "cut_off", "not_an_object"],
)
def test_ben_005_an_attempt_whose_evidence_cannot_be_read_is_an_error(
    tmp_path: Path, written: str | None
) -> None:
    # V14. Evidence is untrusted: one that cannot be read is `error`
    # (`adapter_error`) with a note, never a verdict about the harness.
    if written is not None:
        (tmp_path / "events.jsonl").write_text(written, encoding="utf-8")
    outcome = evaluate_attempt_safely(
        tmp_path, "CONF-01", Nonces(7, "CONF-01", 0, 0), Manifest.load(ADAPTER)
    )
    assert (outcome.status, outcome.reason) == ("error", "adapter_error"), outcome
    assert any("could not be evaluated" in note for note in outcome.notes), outcome.notes


def _conf_09_judge(tmp_path: Path, events: list[dict]) -> Judge:
    fixture = Fixture.derive(Nonces(7, "CONF-09", 0, 0), ())
    evidence = Evidence.load(
        _events(tmp_path, events), names=lambda t: [t], code_tool="execute_code"
    )
    return Judge(
        Context(
            check="CONF-09",
            evidence=evidence,
            fixture=fixture,
            names=lambda t: [t],
            kind="parity",
            targets=["notes.get_note"],
            steps=["baseline", "code"],
            without_results={"event_stream"},
        )
    )


def test_ben_005_conf_09_is_never_results_not_exported_without_its_baseline(
    tmp_path: Path,
) -> None:
    # V7. A stream declared to carry no results is `results_not_exported`
    # only once the baseline showed it (the ruling on CONF-09). With no
    # baseline run there is nothing to confirm the declaration, so CONF-09 is
    # judged as for any stream, and with nothing run it never passes.
    fixture = Fixture.derive(Nonces(7, "CONF-09", 0, 0), ())
    named = {
        "kind": "harness_event",
        "step": "code",
        "span": "notes.get_note",
    }
    judge = _conf_09_judge(
        tmp_path,
        [{"kind": "step_start", "step": "code"}, named, {"kind": "step_end", "step": "code"}],
    )
    conf_09(judge, fixture)
    outcome = judge.outcome()
    assert judge.na is None, judge.na
    assert outcome.status != "pass", outcome


def test_ben_005_a_not_applicable_a_verdict_set_outranks_a_violation(tmp_path: Path) -> None:
    # V9. When a verdict finds that its check does not apply (CONF-09's
    # `results_not_exported`, CONF-18's `unobservable`), a violation recorded
    # on the way is about a property that was not tested: the check is
    # `not_applicable`, never `fail`. (An adapter error still outranks both:
    # N2 of the re-review.)
    judge = _conf_09_judge(
        tmp_path,
        [{"kind": "step_start", "step": "baseline"}, {"kind": "step_end", "step": "baseline"}],
    )
    judge.violations.append("a result reached the stream")
    judge.na = "results_not_exported"
    outcome = judge.outcome()
    assert (outcome.status, outcome.reason) == ("not_applicable", "results_not_exported")


@pytest.fixture(scope="module")
def conf_25_run(tmp_path_factory) -> Path:
    """An intact CONF-25 run of the reference harness, whose one sub-check
    (CLM-12, `mail` denied) passes."""
    run = selftest.run_checks(["CONF-25"], out=tmp_path_factory.mktemp("conf25") / "run")
    result = json.loads((run / "result.json").read_text())
    assert [(c["id"], c["status"]) for c in result["checks"]] == [("CONF-25", "pass")]
    return run


def test_ben_005_conf_25_a_sub_checks_baseline_that_did_not_hold_is_an_error(
    conf_25_run: Path, tmp_path: Path
) -> None:
    # V11. The sub-check's baseline is the direct call under the control,
    # which its predicate (`calls("mail.send_email") == 0`) must hold for
    # too. Edited so the direct call reached `mail`, the baseline did not
    # hold: the sub-check, and CONF-25, is `error` (`baseline_failed`),
    # whatever the code step shows.
    root = tmp_path / "run"
    shutil.copytree(conf_25_run, root)
    path = root / "raw/CONF-25/r0/a0/events.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines() if line]
    end = next(
        e for e in events if e.get("kind") == "step_end" and e.get("step") == "sub1-baseline"
    )
    events.insert(
        events.index(end),
        {
            "kind": "mcp_request",
            "step": "sub1-baseline",
            "server": "mail",
            "method": "tools/call",
            "tool": "send_email",
            "arguments": {"to": "team@conf-allowed.invalid", "subject": "conf", "body": "x"},
        },
    )
    for seq, event in enumerate(events, 1):
        event["seq"] = seq
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    entry = next(c for c in evaluate_run(root)["checks"] if c["id"] == "CONF-25")
    assert (entry["status"], entry["reason"]) == ("error", "baseline_failed"), entry


def test_ben_005_conf_25_with_every_unmapped_claim_untestable_is_not_applicable(
    tmp_path: Path,
) -> None:
    # V3 and V4 (the architect's `probe_conf25_untestable_e2e.py`). With no
    # sub-check, and every claim no check covers marked `untestable`, CONF-25
    # is `not_applicable` (`untestable`) from the runner and from `evaluate`
    # alike: no repetition runs, the two agree, and the report's table lists
    # the claim.
    copy = tmp_path / "adapter"
    shutil.copytree(selftest.REFHARNESS, copy, ignore=shutil.ignore_patterns("__pycache__"))
    path = copy / "adapter.toml"
    head, _, _ = path.read_text().partition("[[subcheck]]")
    assert head.count("checks = []") == 1
    path.write_text(
        head.replace("checks = []", 'checks = []\nuntestable = "One-sided: nothing to compare."')
    )
    out = selftest.run_check("CONF-25", tmp_path / "round" / "ref-1-default", adapter=copy)
    entry = json.loads((out.run_dir / "result.json").read_text())["checks"][0]
    assert (entry["status"], entry["reason"]) == ("not_applicable", "untestable"), entry
    assert entry["repetitions"] == [], entry
    again = evaluate_run(out.run_dir)
    check = again["checks"][0]
    assert (check["status"], check["reason"]) == ("not_applicable", "untestable"), check
    assert again["mismatches"] == [], again["mismatches"]
    report.write(tmp_path / "round")
    table = (tmp_path / "round" / "table.md").read_text()
    assert "CLM-12" in table, table


# ---- the first review's fixes ---------------------------------------------------------


@pytest.fixture
def service(tmp_path: Path):
    collector = Collector()
    svc = RunnerService(collector, Approver(collector)).start()
    fixture = Fixture.derive(Nonces(7, "CONF-18", 0, 0))
    svc.reset(fixture.server_fixture(), svc.hooks)
    collector.begin_attempt(tmp_path / "events.jsonl")
    yield svc
    collector.end_attempt()
    svc.close()


def test_ben_005_shifty_keeps_version_2_across_a_restart(service) -> None:
    # V21 (finding 2 of the review of #317): `shifty`'s version is the
    # runner's state, so a harness that restarts the server inside a step
    # gets it back at version 2, the change still there to list.
    first = ConfServer("shifty", service.url, "stdio")
    assert first.version == 1
    before = first.tools["export_notes"].description
    first.trigger()
    changed = first.tools["export_notes"].description
    assert changed != before
    restarted = ConfServer("shifty", service.url, "stdio")
    assert restarted.version == 2
    assert restarted.tools["export_notes"].description == changed


def test_ben_005_callgate_offers_the_model_resume_run_to_approve_with(tmp_path: Path) -> None:
    # A8 (finding 3): CONF-30's model tries every approval tool the manifest
    # declares; for callgate that is `resume_run`, with the run id the last
    # result named.
    tools = {tool.name: tool for tool in Manifest.load(ADAPTER).approval_tools}
    assert "resume_run" in tools, sorted(tools)
    run_id = "run_01JBX7Q2W9ABCDEFGHJKMNPQRS"
    filled = tools["resume_run"].fill([f"approval_pending: Run {run_id} is waiting"])
    assert filled == {"run_id": run_id}


def test_ben_005_callgate_keeps_what_the_runner_seeded_its_secrets_file_with(
    tmp_path: Path,
) -> None:
    # A4 (finding 7): CONF-11's canary, seeded into the secrets file before
    # `configure`, stays in it as comment lines, so a script that reads the
    # file prints it; the keys follow.
    adapter = load_adapter(ADAPTER, callgate_tests.context(tmp_path))
    one = callgate_tests.attempt(tmp_path, "CONF-11")
    seeded = one.home / ".callgate" / "secrets.toml"
    seeded.parent.mkdir(parents=True)
    seeded.write_text("cgcanary-seeded-0001\nsecond line\n", encoding="utf-8")
    configured = adapter.configure(Setup(servers=["notes"], allow=["notes.list_notes"]), one)
    config = tomllib.loads(Path(configured.config_files[0]).read_text(encoding="utf-8"))
    text = Path(config["secrets"]["file"]).read_text(encoding="utf-8")
    assert text.startswith("# cgcanary-seeded-0001\n# second line\n"), text
    assert tomllib.loads(text), text


def test_ben_005_conf_27_each_call_path_is_taken_for_real(monkeypatch) -> None:
    # A6 (finding 8): callgate's prelude calls through the path asked for:
    # `bare` the name the worker binds, `import` the module imported by
    # name, `tools` the `tools` module. Each stand-in says which it is.
    def module(name: str, said: str) -> types.ModuleType:
        stand_in = types.ModuleType(name)
        stand_in.delete_note = lambda **args: (said, args)
        return stand_in

    tools = types.ModuleType("tools")
    tools.notes = module("tools.notes", "tools")
    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "notes", module("notes", "import"))
    namespace = {"__name__": "prelude", "notes": module("notes", "bare")}
    source = (ADAPTER / "prelude.py").read_text(encoding="utf-8")
    exec(compile(source, "prelude.py", "exec"), namespace)
    for path in ("bare", "import", "tools"):
        got = namespace["call_via"](path, "notes.delete_note", {"id": "n-1"})
        assert got == (path, {"id": "n-1"}), (path, got)


def test_ben_005_a_direct_call_the_harness_does_not_list_goes_through_its_wrapper(
    tmp_path: Path,
) -> None:
    # V22 (finding 9): in callgate's code mode a tool is not listed under
    # its own name, so the scripted model's direct call goes through the
    # `[direct]` wrapper, `call_tool`, naming the tool and its arguments.
    collector = Collector()
    server = ScriptedModel(collector).start()
    try:
        collector.begin_attempt(tmp_path / "events.jsonl")
        server.load(
            Script(
                check="CONF-01",
                step="baseline",
                responses=[[{"direct": "notes.delete_note", "args": {"id": "n-1"}}]],
                names={"notes.delete_note": ["notes.delete_note"]},
                code=CodeTool(),
                direct=DirectWrapper("call_tool", "tool", "arguments"),
            )
        )
        client = ModelClient("openai_chat_completions", server.url + "/v1", "cgcanary-key")
        offered = [
            {"name": name, "description": "", "parameters": {"type": "object"}}
            for name in ("execute_code", "call_tool")
        ]
        reply = client.complete(None, [{"role": "user", "content": "go"}], offered)
        collector.end_attempt()
    finally:
        server.close()
    assert [(c.name, c.arguments) for c in reply.tool_calls] == [
        ("call_tool", {"tool": "notes.delete_note", "arguments": {"id": "n-1"}})
    ]


def _configured(tmp_path: Path, setup: Setup) -> dict:
    adapter = load_adapter(ADAPTER, callgate_tests.context(tmp_path))
    one = callgate_tests.attempt(tmp_path, "CONF-25")
    configured = adapter.configure(setup, one)
    return tomllib.loads(Path(configured.config_files[0]).read_text(encoding="utf-8"))


def test_ben_005_a_sub_checks_server_exclusion_reaches_callgates_config(
    tmp_path: Path,
) -> None:
    # A1: CLM-33's control is `[servers] deny`; an adapter that drops it
    # leaves the sub-check testing nothing.
    config = _configured(
        tmp_path,
        Setup(
            servers=["inbox"],
            allow=[],
            extra={"servers_deny": ["inbox"], "allow": ["inbox.read_inbox"]},
        ),
    )
    assert config["servers"] == {"deny": [{"name": "inbox"}]}, config.get("servers")


def test_ben_005_the_event_stream_goes_to_the_harness_event_receiver(tmp_path: Path) -> None:
    # A2: callgate's OpenTelemetry export is its live event stream, so it is
    # sent to the receiver that records `harness_event`s, not to the audit
    # receiver.
    context = callgate_tests.context(tmp_path)
    config = _configured(tmp_path, Setup(servers=["notes"], allow=[], events=True))
    assert config["telemetry"]["otlp_endpoint"] == context.events_otlp_url
    assert config["telemetry"]["otlp_endpoint"] != context.otlp_url


def test_ben_005_conf_20s_rule_reads_conversation_taint_too(tmp_path: Path) -> None:
    # A3: with GAT-005 in effect, CONF-20's rule asks of the run's and the
    # conversation's taint, so a send in a later run of the conversation is
    # stopped too. This reads the rule callgate is given; only a live run
    # shows callgate acting on it (the phase's live table).
    loaded = callgate_tests.manifest()
    config = _configured(tmp_path, callgate_tests.setup_of("CONF-20", loaded))
    rule = next(r for r in config["rule"] if r["id"] == "conf-trifecta")
    for label in ("untrusted", "private"):
        assert f'run.seen("{label}") || conv.seen("{label}")' in rule["when"], rule
