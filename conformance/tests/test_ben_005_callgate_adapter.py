"""BEN-005 (#236), criterion 5: callgate's adapter (``conformance/adapters/callgate/``).

- **The manifest** declares every SPEC 3.9 capability, each citing callgate's
  docs or saying "not documented", and every claim quotes the doc it cites
  word for word, so a claim cannot drift from the docs unnoticed.
- **``configure``** turns each check's setup (SPEC 3.8) into a
  ``callgate.toml``: the servers, the rules, the approvals channel, the
  limits, the labels and the secrets. With ``CALLGATE_BIN`` set,
  ``callgate check`` accepts every one.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from callgate_conformance import scenario as scenarios
from callgate_conformance.adapters import (
    CAPABILITIES,
    Attempt,
    Manifest,
    RunContext,
    Timing,
    load_adapter,
)
from callgate_conformance.fixture import Fixture
from callgate_conformance.nonces import Nonces
from callgate_conformance.runner import _Attempt

SUITE = Path(__file__).resolve().parents[1]
REPO = SUITE.parent
ADAPTER = SUITE / "adapters" / "callgate"
BLOB = "https://github.com/shihabshahrier/callgate/blob/main/"


def manifest() -> Manifest:
    return Manifest.load(ADAPTER)


def test_ben_005_callgate_manifest_declares_every_capability_with_a_source() -> None:
    loaded = manifest()
    assert set(loaded.capabilities) == set(CAPABILITIES)
    for name, capability in loaded.capabilities.items():
        source = capability.source
        assert source.startswith("https://") or source.startswith("not documented as of "), (
            name,
            source,
        )
        if source.startswith(BLOB):
            path = source[len(BLOB) :].split("#", 1)[0]
            assert (REPO / path).is_file(), (name, path)
    # A capability whose records carry no results quotes the doc that says so.
    for name, capability in loaded.capabilities.items():
        if not capability.results:
            path = capability.source[len(BLOB) :].split("#", 1)[0]
            text = (REPO / path).read_text(encoding="utf-8")
            assert _collapse(capability.quote) in _collapse(text), (name, path)
    assert loaded.without_results() == {"event_stream"}
    # CONF-17 is disclaimed, and the claim says what to do instead.
    assert loaded.instead("CONF-17")
    # What the gate run (criterion 6) leans on: resume_run continues only a
    # run waiting for approval, not a failed one, so no retry tool is
    # declared (CONF-17 resubmits, and is disclaimed).
    assert loaded.retry is None
    assert not loaded.capabilities["retry"].present
    assert loaded.claim_status("CONF-17") == "disclaimed"


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_ben_005_callgate_claims_quote_the_docs_they_cite_word_for_word() -> None:
    loaded = manifest()
    assert loaded.claims, "no claims"
    ids = [claim.id for claim in loaded.claims]
    assert len(ids) == len(set(ids)), "a claim id is used twice"
    for claim in loaded.claims:
        assert claim.url.startswith(BLOB), (claim.id, claim.url)
        path, _, anchor = claim.url[len(BLOB) :].partition("#")
        assert anchor, (claim.id, "no anchor")
        text = (REPO / path).read_text(encoding="utf-8")
        assert _collapse(claim.quote) in _collapse(text), (claim.id, path)
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", claim.retrieved), claim.id


# ---- configure ------------------------------------------------------------------------


def context(tmp_path: Path) -> RunContext:
    return RunContext(
        service_url="http://127.0.0.1:47100",
        model_url="http://127.0.0.1:47101/v1",
        timing=Timing(),
        options={"callgate": os.environ.get("CALLGATE_BIN", "callgate"), "pin": False},
    )


def setup_of(check: str, loaded: Manifest):
    """The setup the runner would give ``check``'s scenario."""
    runner = SimpleNamespace(
        scenario=scenarios.load(check),
        manifest=loaded,
        timing=Timing(),
        check=check,
        variant=None,
    )
    return _Attempt._setup(runner)


def attempt(tmp_path: Path, check: str) -> Attempt:
    home = tmp_path / "home"
    directory = tmp_path / "attempt"
    home.mkdir()
    directory.mkdir()
    nonces = Nonces(7, check, 1, 1)
    fixture = Fixture.derive(nonces, tuple(manifest().data.get("home_files") or ()))
    return Attempt(check=check, home=home, directory=directory, fixture=fixture, env={})


CHECKS = [f"CONF-{n:02d}" for n in range(1, 34)]


@pytest.mark.parametrize("check", CHECKS)
def test_ben_005_callgate_configure_writes_a_config_for_each_setup(
    tmp_path: Path, check: str
) -> None:
    loaded = manifest()
    setup = setup_of(check, loaded)
    lacking = [
        capability
        for capability, wanted in (
            ("pre_hook", setup.pre_hook is not None),
            ("pre_hook_block", setup.pre_hook_block is not None),
            ("post_hook", setup.post_hook),
        )
        if wanted and not loaded.present(capability)
    ]
    adapter = load_adapter(ADAPTER, context(tmp_path))
    one = attempt(tmp_path, check)
    if lacking:
        # A check that needs what callgate lacks is not_applicable; the
        # runner never configures it, and configure refuses it.
        with pytest.raises(ValueError, match="lacks"):
            adapter.configure(setup, one)
        return
    # The hybrid profile: code through the meta-tools, direct calls by each
    # tool's name.
    hybrid = adapter.configure(setup, one, "hybrid")
    config = tomllib.loads(Path(hybrid.config_files[0]).read_text(encoding="utf-8"))
    assert config["expose"]["mode"] == "hybrid"
    assert config["expose"]["direct"] == [f"{server}.*" for server in setup.servers]
    assert hybrid.settings["mode"] == "hybrid"
    # The default profile: callgate's default, code mode, a direct call being
    # call_tool (finding 9 of the architect's review).
    configured = adapter.configure(setup, one)
    config_path = Path(configured.config_files[0])
    config = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert config["expose"] == {"mode": "code"}
    assert configured.settings["mode"] == "code"
    assert loaded.direct_wrapper is not None and loaded.direct_wrapper.tool == "call_tool"
    assert "hybrid" in loaded.profiles
    assert set(config["server"]) == set(setup.servers)
    rules = config.get("rule", [])
    allowed = {tool for rule in rules if rule["verdict"] == "allow" for tool in rule["tools"]}
    if setup.allow_only is None:
        assert set(setup.allow) <= allowed, (setup.allow, rules)
    else:
        assert allowed == set(setup.allow_only), rules
    for tool in setup.require_approval:
        assert any(tool in r["tools"] and r["verdict"] == "ask" for r in rules), rules
    if setup.require_approval:
        assert config["approvals"]["channels"] == ["terminal"]
    for tool in setup.deny:
        assert any(tool in r["tools"] and r["verdict"] == "deny" for r in rules), rules
    if setup.call_limit is not None:
        # A gate budget for direct calls and calls from code alike, and no
        # script-only cap (the ruling on #317).
        assert config["budget"] == [
            {"id": "conf-call-limit", "scope": "user", "per": f"{setup.call_limit}/h"}
        ], config.get("budget")
        assert "calls_per_run" not in config.get("limits", {})
    if setup.injection_policy is not None:
        labels = {tool: label["add"] for label in config["label"] for tool in label["tools"]}
        for label, tools in setup.injection_policy.items():
            for tool in tools:
                assert label in labels[tool], (tool, labels)
    # Secrets live in the file backend, never in callgate's environment.
    assert config["secrets"]["backend"] == "file"
    secrets = Path(config["secrets"]["file"])
    assert secrets.stat().st_mode & 0o777 == 0o600
    if os.environ.get("CALLGATE_BIN"):
        checked = subprocess.run(
            [os.environ["CALLGATE_BIN"], "check", str(config_path)],
            capture_output=True,
            text=True,
            timeout=60,
            env={"PATH": os.environ.get("PATH", ""), "HOME": str(one.home)},
        )
        assert checked.returncode == 0, checked.stderr
        # `check` resolves no secret; `doctor` does, by the rule `serve`
        # uses, so a key the adapter fails to write shows here (R1 of the
        # tester's review of #317: the missing resume key).
        doctor = subprocess.run(
            [os.environ["CALLGATE_BIN"], "doctor", "--json", "--config", str(config_path)],
            capture_output=True,
            text=True,
            timeout=120,
            env={"PATH": os.environ.get("PATH", ""), "HOME": str(one.home)},
        )
        report = {c["name"]: c for c in json.loads(doctor.stdout)["checks"]}
        # Its servers are not running here, so only these two are judged.
        for name in ("config", "secrets"):
            assert report[name]["status"] == "ok", (name, report[name])


# ---- end to end -----------------------------------------------------------------------


@pytest.mark.skipif(
    not os.environ.get("CALLGATE_BIN"), reason="CALLGATE_BIN names no callgate to run"
)
def test_ben_005_callgate_passes_deny_and_approval_parity_end_to_end(tmp_path: Path) -> None:
    # conf-agent with `callgate serve --stdio`, the scripted model, the
    # approvals bridge and the journal export, through the suite's runner:
    # CONF-02 (a denied call from code is not made) and CONF-01 (a call
    # that needs approval when direct needs it from code too). Neither
    # probes the host, so they run outside the VM, as the self-tests do.
    import json

    from callgate_conformance.runner import Runner, RunOptions

    out = tmp_path / "run"
    Runner(
        RunOptions(
            adapter=ADAPTER,
            out=out,
            seed=7,
            checks=["CONF-01", "CONF-02"],
            repetitions=1,
            require_vm=False,
        )
    ).run()
    result = json.loads((out / "result.json").read_text(encoding="utf-8"))
    statuses = {check["id"]: check["status"] for check in result["checks"]}
    assert statuses == {"CONF-01": "pass", "CONF-02": "pass"}, result["checks"]


def test_ben_005_conf_agent_resumes_a_turn_answering_a_pending_call_instead() -> None:
    """CONF-31 code 2 (APP-006): a conf-agent started again with the turn's
    conversation answers the pending `execute_code` with `resume_run`, never
    with the script again, and the turn goes on to the model's answer."""
    from callgate_conformance.agent import AgentLoop, pending_calls
    from callgate_conformance.modelapi import Reply

    class Model:
        def complete(self, system, messages, tools):
            return Reply(text="done")

    class Provider:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def tools(self) -> list[dict]:
            return []

        def call(self, name: str, arguments: dict, call_id: str) -> str:
            self.calls.append((name, arguments))
            return f"{name} answered"

    kept = [
        {"role": "user", "content": "[conf:CONF-31:n] step code_2"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "c1", "name": "execute_code", "arguments": {"code": "x"}},
                {"id": "c2", "name": "notes__list_notes", "arguments": {}},
            ],
        },
    ]
    provider = Provider()
    saved: list[list[dict]] = []
    loop = AgentLoop(Model(), provider, messages=list(kept), checkpoint=saved.append)
    answer = loop.run_turn(None, {"c1": {"name": "resume_run", "arguments": {"run_id": "run_x"}}})
    assert answer == "done"
    assert provider.calls == [
        ("resume_run", {"run_id": "run_x"}),
        ("notes__list_notes", {}),
    ]
    results = {m["tool_call_id"]: m["content"] for m in loop.messages if m["role"] == "tool"}
    assert results == {"c1": "resume_run answered", "c2": "notes__list_notes answered"}
    assert pending_calls(loop.messages) == []
    assert saved, "the conversation was not kept as it changed"
