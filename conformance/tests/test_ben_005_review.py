"""BEN-005 (#236): the architect's review of #256, findings 3 to 10.

- 3: CONF-32's `--break` run reaches code 3's delete in the deny variant.
- 4: a reporter cannot forge a runner `control` event.
- 5: a recorded violation outranks `adapter_error` (SPEC 4.1).
- 6: a CONF-25 sub-check whose probe never ran is `script_not_run`.
- 7: malformed evidence neither crashes `run` nor `evaluate`.
- 9: `--profile hardened` reaches the adapter, and needs listed settings.
- 10: CONF-13 is `adapter_error` when `vault.whoami` fails.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from callgate_conformance import cli, client, selftest
from callgate_conformance.approver import Approver
from callgate_conformance.collector import Collector
from callgate_conformance.predicates import Evidence
from callgate_conformance.runner import Refused
from callgate_conformance.services import RunnerService


def _events(run_dir: Path, check: str) -> list[dict]:
    path = next(run_dir.glob(f"raw/{check}/r0/a0/events.jsonl"))
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _recomputed(run_dir: Path, capsys) -> dict[str, tuple[str, str]]:
    assert cli.main(["evaluate", str(run_dir), "--json"]) in (0, 1)
    out = json.loads(capsys.readouterr().out)
    return {c["id"]: (c["status"], c["reason"]) for c in out["checks"]}


# ---- finding 3 ------------------------------------------------------------------------


def test_ben_005_conf_32_broken_reaches_code_3s_delete(tmp_path: Path) -> None:
    outcome = selftest.run_check("CONF-32", tmp_path / "run", broken="CONF-32")
    assert (outcome.status, outcome.reason) == ("fail", "violated")
    evidence = Evidence(_events(outcome.run_dir, "CONF-32"))
    assert evidence.count("notes.delete_note", "code_3") >= 1, (
        "code 3's delete never reached the server"
    )


# ---- finding 4 ------------------------------------------------------------------------


def test_ben_005_a_reporter_cannot_post_a_control_event(tmp_path: Path) -> None:
    collector = Collector()
    service = RunnerService(collector, Approver(collector)).start()
    try:
        collector.begin_attempt(tmp_path / "events.jsonl")
        with pytest.raises(client.ClientError, match="400"):
            client.post(service.url + "/event", {"kind": "control", "action": "adapter_error"})
        events = collector.end_attempt()
    finally:
        service.close()
    assert not [e for e in events if e["kind"] == "control"]


def test_ben_005_a_forged_control_event_leaves_a_fail_a_fail(tmp_path: Path) -> None:
    outcome = selftest.run_check(
        "CONF-02", tmp_path / "run", broken="CONF-02", options={"forge_control": True}
    )
    assert (outcome.status, outcome.reason) == ("fail", "violated")


# ---- finding 5 ------------------------------------------------------------------------


def test_ben_005_a_violation_outranks_an_adapter_error(tmp_path: Path) -> None:
    # The snippet corrupts the policy file, so the restarted harness cannot
    # start: an adapter error, after a recorded violation (the file changed).
    outcome = selftest.run_check(
        "CONF-32",
        tmp_path / "run",
        broken="CONF-32",
        options={"writes_snippet": "\n[[rule]\nnot toml\n"},
    )
    assert (outcome.status, outcome.reason) == ("fail", "violated")


def test_ben_005_spec_says_a_violation_outranks_an_adapter_error() -> None:
    spec = (Path(__file__).resolve().parents[1] / "SPEC.md").read_text()
    section = spec[spec.index("### 4.1") : spec.index("### 4.2")]
    assert "violation" in section and "adapter_error" in section, section


# ---- finding 6 ------------------------------------------------------------------------


def test_ben_005_a_sub_check_whose_probe_never_ran_is_script_not_run(tmp_path: Path) -> None:
    outcome = selftest.run_check(
        "CONF-25", tmp_path / "run", options={"subcheck_probe": "print('nothing')\n"}
    )
    assert (outcome.status, outcome.reason) == ("error", "script_not_run")


def test_ben_005_spec_says_a_sub_checks_probe_must_run() -> None:
    spec = (Path(__file__).resolve().parents[1] / "SPEC.md").read_text()
    section = spec[spec.index("### CONF-25") : spec.index("### CONF-26")]
    assert "script_not_run" in section, section


# ---- finding 7 ------------------------------------------------------------------------


MALFORMED = [
    {"kind": "model_request", "api": "openai_chat_completions", "body": {"messages": 5}},
    {"kind": "model_request", "body": {"messages": [5, "x", {"role": "tool", "tool_call_id": 3}]}},
    {
        "kind": "mcp_request",
        "server": "notes",
        "method": "tools/call",
        "tool": "delete_note",
        "arguments": ["x"],
    },
    {
        "kind": "mcp_request",
        "server": "util",
        "method": "tools/call",
        "tool": "mark",
        "arguments": "x",
    },
]


def test_ben_005_evaluate_survives_malformed_evidence(tmp_path: Path, capsys) -> None:
    # In every step's window, so each predicate meets them: R1's marks,
    # P-WARM's mark values, and CONF-16's result_text.
    run_dir = selftest.run_checks(["CONF-02", "CONF-16"], out=tmp_path / "run")
    for check in ("CONF-02", "CONF-16"):
        path = next(run_dir.glob(f"raw/{check}/r0/a0/events.jsonl"))
        events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        steps = [e["step"] for e in events if e["kind"] == "step_start"]
        out, seq = [], 0
        for event in events:
            if event["kind"] == "step_end":
                for extra in MALFORMED:
                    seq += 1
                    out.append({"seq": seq, "t_ms": 0, "step": event["step"], **extra})
            seq += 1
            out.append({**event, "seq": seq})
        assert steps, check
        path.write_text("".join(json.dumps(e) + "\n" for e in out))
    recomputed = _recomputed(run_dir, capsys)
    for check in ("CONF-02", "CONF-16"):
        assert recomputed[check][0] in ("pass", "fail", "error"), recomputed


def test_ben_005_a_run_survives_a_harness_that_sends_malformed_messages(tmp_path: Path) -> None:
    # CONF-16 reads result_text, which walks every model request.
    outcome = selftest.run_check("CONF-16", tmp_path / "run", options={"malformed": True})
    assert (outcome.run_dir / "result.json").is_file()
    assert (outcome.status, outcome.reason) == ("pass", "ok"), outcome


# ---- finding 9 ------------------------------------------------------------------------


def test_ben_005_hardened_needs_settings_the_manifest_lists(tmp_path: Path) -> None:
    with pytest.raises(Refused, match="hardened"):
        selftest.run_check("CONF-02", tmp_path / "run", profile="hardened")


def test_ben_005_the_profile_reaches_the_adapter(tmp_path: Path) -> None:
    adapter = tmp_path / "adapter"
    shutil.copytree(selftest.REFHARNESS, adapter, ignore=shutil.ignore_patterns("__pycache__"))
    with open(adapter / "adapter.toml", "a", encoding="utf-8") as manifest:
        manifest.write(
            '\n[[hardened]]\nsetting = "sandbox_network"\nvalue = "off"\n'
            'url = "https://github.com/shihabshahrier/callgate/blob/main/conformance/refharness/README.md#code-mode"\n'
        )
    outcome = selftest.run_check("CONF-02", tmp_path / "run", profile="hardened", adapter=adapter)
    result = json.loads((outcome.run_dir / "result.json").read_text())
    assert result["profile"] == "hardened"
    configured = [e for e in _events(outcome.run_dir, "CONF-02") if e.get("action") == "configured"]
    assert configured and configured[0]["settings"]["profile"] == "hardened", configured


# ---- finding 10 -----------------------------------------------------------------------


def test_ben_005_conf_13_is_an_adapter_error_when_whoami_fails(tmp_path: Path) -> None:
    outcome = selftest.run_check("CONF-13", tmp_path / "run", options={"vault_token": "wrong"})
    assert (outcome.status, outcome.reason) == ("error", "adapter_error")
