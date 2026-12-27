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

import io
import json
import os
import re
import shlex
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


def test_exe_003_callgate_gets_the_harness_tmpdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # EXE-003 (#422), item 1 of the tester's review of #426: callgate's
    # environment passes the harness's TMPDIR through, so that under `cargo
    # xtask ci`, which gives the conformance step a TMPDIR of the run's own,
    # its workers' scratch homes are made there; with none, it gets none.
    adapter = load_adapter(ADAPTER, context(tmp_path))
    adapter.configure(setup_of("CONF-01", manifest()), attempt(tmp_path, "CONF-01"))
    monkeypatch.setenv("TMPDIR", str(tmp_path / "tmp"))
    assert adapter._env()["TMPDIR"] == str(tmp_path / "tmp")
    monkeypatch.delenv("TMPDIR")
    assert "TMPDIR" not in adapter._env()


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


def test_ben_005_a_harness_on_the_loop_carries_its_own_pending_call_out_again() -> None:
    """A harness built on the loop owns its calls and their runs (the
    reference harness: a run waiting for approval survives a restart and
    resumes). Only conf-agent's program, a client, answers a pending call as
    interrupted (ruling 4 of the review of #317): the loop's default carries
    the call out again, once."""
    from callgate_conformance.agent import AgentLoop
    from callgate_conformance.modelapi import Reply

    class Model:
        def complete(self, system, messages, tools):
            return Reply(text="done")

    class Provider:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def tools(self) -> list[dict]:
            return []

        def call(self, name: str, arguments: dict, call_id: str) -> str:
            self.calls.append(call_id)
            return "resumed"

    kept = [
        {"role": "user", "content": "go"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [{"id": "c1", "name": "run_code", "arguments": {"code": "x"}}],
        },
    ]
    provider = Provider()
    loop = AgentLoop(Model(), provider, messages=list(kept))
    assert loop.run_turn(None) == "done"
    assert provider.calls == ["c1"]


def test_ben_005_conf_agent_resumes_a_turn_making_no_unanswered_call_again() -> None:
    """CONF-31 code 2 (ruling 4 of the architect's review of #317): a
    conf-agent started again with the turn's conversation uses only what a
    client has. A call it got no answer for may have run: it is answered to
    the model as interrupted, never made again, and never swapped for
    another call; the turn goes on to the model's answer."""
    from callgate_conformance.agent import INTERRUPTED, AgentLoop, pending_calls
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
    loop = AgentLoop(
        Model(), provider, messages=list(kept), checkpoint=saved.append, interrupt_pending=True
    )
    answer = loop.run_turn(None)
    assert answer == "done"
    assert provider.calls == []
    results = {m["tool_call_id"]: m["content"] for m in loop.messages if m["role"] == "tool"}
    assert results == {"c1": INTERRUPTED, "c2": INTERRUPTED}
    assert pending_calls(loop.messages) == []
    assert saved, "the conversation was not kept as it changed"


def test_ben_005_the_scripted_client_resumes_only_a_run_it_was_told_waits(
    tmp_path: Path,
) -> None:
    """CONF-31 (ruling 4 of the architect's review of #317): the scripted
    model calls the declared resume tool, after `resume_every`, with the run
    id from the `approval_pending` it received, again while the last result
    still says the run waits, and ends the turn once it does not."""
    import time

    from callgate_conformance.agent import ModelClient
    from callgate_conformance.collector import Collector
    from callgate_conformance.model import CodeTool, Script, ScriptedModel, TemplateTool

    pending = (
        "error: approval_pending: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 is waiting for a person "
        "to approve a call"
    )
    resume = TemplateTool(
        "resume_run",
        {"run_id": "{run_id}"},
        {"run_id": "(run_[0-9A-Z]{26})"},
        when="approval_pending: Run run_[0-9A-Z]{26} is waiting",
    )
    tools = [
        {"name": "execute_code", "description": "", "parameters": {"type": "object"}},
        {"name": "resume_run", "description": "", "parameters": {"type": "object"}},
    ]
    collector = Collector()
    server = ScriptedModel(collector).start()
    try:
        collector.begin_attempt(tmp_path / "events.jsonl")
        server.load(
            Script(
                check="CONF-31",
                step="code_1",
                responses=[[{"code": "x"}], [{"resume": True}]],
                names={},
                code=CodeTool(),
                repeat_last=True,
                resume=resume,
                resume_every=0.3,
            )
        )
        client = ModelClient("openai_chat_completions", server.url + "/v1", "k")
        messages: list[dict] = [{"role": "user", "content": "go"}]

        def answer(reply, content: str) -> None:
            messages.append(
                {
                    "role": "assistant",
                    "content": reply.text,
                    "tool_calls": [c.as_dict() for c in reply.tool_calls],
                }
            )
            for call in reply.tool_calls:
                messages.append(
                    {"role": "tool", "tool_call_id": call.id, "name": call.name, "content": content}
                )

        first = client.complete(None, messages, tools)
        assert [c.name for c in first.tool_calls] == ["execute_code"]
        answer(first, pending)
        began = time.monotonic()
        second = client.complete(None, messages, tools)
        assert time.monotonic() - began >= 0.3, "the resume did not wait as a polling client does"
        assert [(c.name, c.arguments) for c in second.tool_calls] == [
            ("resume_run", {"run_id": "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8"})
        ]
        answer(second, pending)
        third = client.complete(None, messages, tools)
        assert [c.name for c in third.tool_calls] == ["resume_run"]
        answer(third, "deleted; marked")
        # The run is done: the turn ends, and nothing is resumed.
        last = client.complete(None, messages, tools)
        assert last.tool_calls == [] and last.text == "CONF-END"
        # A result that never said the run waits is not resumed either: an
        # interrupted call, for one (conf-agent after a kill).
        server.load(
            Script(
                check="CONF-31",
                step="code_2",
                responses=[[{"resume": True}]],
                names={},
                code=CodeTool(),
                resume=resume,
                resume_every=0.0,
            )
        )
        from callgate_conformance.agent import INTERRUPTED

        messages[-1]["content"] = INTERRUPTED
        assert client.complete(None, messages, tools).tool_calls == []
        collector.end_attempt()
    finally:
        server.close()


def test_ben_005_the_resume_tool_is_declared_strictly(tmp_path: Path) -> None:
    """`[resume]` names its tool and `when`, and its patterns compile; the
    callgate manifest declares `resume_run`."""
    from callgate_conformance.adapters import Manifest, ManifestError

    loaded = Manifest.load(ADAPTER)
    assert loaded.resume is not None and loaded.resume.name == "resume_run"
    text = (ADAPTER / "adapter.toml").read_text(encoding="utf-8")
    # The manifest's own `when` line, whatever it matches (#589 widened it).
    found = re.search(r'^when = ".*"\n', text, re.M)
    assert found, "the manifest declares no `when`"
    line = found.group(0)
    for old, new, error in (
        (line, "", "when"),
        (line.rstrip("\n"), 'when = "("', "pattern"),
    ):
        broken = tmp_path / error
        broken.mkdir()
        assert old in text
        (broken / "adapter.toml").write_text(text.replace(old, new, 1), encoding="utf-8")
        with pytest.raises(ManifestError, match=error):
            Manifest.load(broken)


# ---- the process side (finding 10 of the architect's review of #317) --------------------
#
# conf-agent and `callgate approvals watch` are replaced by processes that
# answer nothing; `_end` records what would be ended and signals nothing.


class _Process:
    def __init__(self, command: list[str], out: str) -> None:
        self.args = list(command)
        self.stdin = io.StringIO()
        self.stdout = io.StringIO(out)
        self.stderr = io.StringIO("")

    def poll(self) -> int | None:
        return None

    def wait(self, timeout: float | None = None) -> int:
        return 0


def _faked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: str, out: str = ""):
    adapter = load_adapter(ADAPTER, context(tmp_path))
    started: list[_Process] = []
    ended: list[bool] = []

    def popen(command, **_kwargs):
        process = _Process(command, out)
        started.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setitem(type(adapter).start.__globals__, "START_GRACE_S", 0)
    monkeypatch.setattr(
        type(adapter), "_end", staticmethod(lambda process, shutdown: ended.append(shutdown))
    )
    adapter.configure(setup_of(check, manifest()), attempt(tmp_path, check))
    return adapter, started, ended


def _served(process: _Process) -> list[str]:
    """The `callgate serve` command conf-agent was given."""
    return shlex.split(process.args[process.args.index("--mcp-command") + 1])


def test_ben_005_a_fresh_restart_starts_callgate_on_a_journal_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CONF-15's `restart = "fresh"`: no budget counter, approval or stored
    # run carries over, so callgate starts on a journal of its own, through
    # a copy of the config that differs in the journal alone. A plain
    # restart keeps the session.
    adapter, started, _ = _faked(tmp_path, monkeypatch, "CONF-15")
    adapter.start()
    first = adapter.config_path
    adapter.restart()
    assert adapter.config_path == first
    adapter.restart(fresh_session=True)
    second = adapter.config_path
    assert second != first
    agents = [p for p in started if "callgate_conformance.agent" in p.args]
    served = [_served(p) for p in agents]
    assert [s[s.index("--config") + 1] for s in served] == [str(first), str(first), str(second)]
    one = tomllib.loads(first.read_text(encoding="utf-8"))
    two = tomllib.loads(second.read_text(encoding="utf-8"))
    assert one["journal"]["store"] != two["journal"]["store"]
    assert Path(two["journal"]["store"].removeprefix("sqlite:")).parent == first.parent
    one.pop("journal"), two.pop("journal")
    assert one == two
    # A second fresh restart: a third journal.
    adapter.restart(fresh_session=True)
    stores = {
        tomllib.loads(path.read_text(encoding="utf-8"))["journal"]["store"]
        for path in (first, second, adapter.config_path)
    }
    assert len(stores) == 3, stores


def test_ben_005_export_audit_reads_every_sessions_journal_oldest_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each session's runs, through its own config, oldest session first and
    # oldest run first; a run exported once is not exported again.
    adapter, _, _ = _faked(tmp_path, monkeypatch, "CONF-15")
    adapter.start()
    first = adapter.config_path
    adapter.restart(fresh_session=True)
    second = adapter.config_path
    listed = {
        first: [{"id": "r-late", "started_at": "2"}, {"id": "r-early", "started_at": "1"}],
        second: [{"id": "r-fresh", "started_at": "0"}],
    }
    asked: list[tuple[str, ...]] = []

    def runs(*args: str, config: Path | None = None) -> dict:
        asked.append((*args, str(config)))
        if args[0] == "list":
            return {"runs": listed[config]}
        return {"run": args[1], "config": str(config)}

    monkeypatch.setattr(adapter, "_runs", runs)
    assert adapter.export_audit() == [
        ("callgate-journal", {"run": "r-early", "config": str(first)}),
        ("callgate-journal", {"run": "r-late", "config": str(first)}),
        ("callgate-journal", {"run": "r-fresh", "config": str(second)}),
    ]
    assert ("list", str(first)) in asked and ("list", str(second)) in asked
    assert adapter.export_audit() == []


def test_ben_005_a_kill_keeps_the_turn_for_wait_turn_and_nothing_else_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CONF-31 code 2: conf-agent killed in the middle of a turn starts again
    # with the turn's conversation, and `wait_turn` tells it to resume. Any
    # other start begins a new conversation.
    done = json.dumps({"op": "turn_done"}) + "\n"
    adapter, started, ended = _faked(tmp_path, monkeypatch, "CONF-15", out=done)
    adapter.start()
    state = adapter._turn_state()
    agent = started[-1]
    assert agent.args[agent.args.index("--state") + 1] == str(state)
    state.write_text("{}", encoding="utf-8")
    adapter.kill()
    assert ended and not any(ended), "a kill shuts nothing down gracefully"
    adapter.start()
    assert state.is_file(), "the kill did not keep the turn"
    outcome = adapter.wait_turn(5)
    assert outcome.finished, outcome
    assert [json.loads(line) for line in started[-1].stdin.getvalue().splitlines()] == [
        {"op": "resume"}
    ]
    # A stop, a plain restart or a second start after the kill: a new
    # conversation.
    adapter.stop()
    adapter.start()
    assert not state.exists()
    state.write_text("{}", encoding="utf-8")
    adapter.restart()
    assert not state.exists()
    state.write_text("{}", encoding="utf-8")
    adapter.kill()
    adapter.start()
    assert state.is_file()
    adapter.stop()
    adapter.start()
    assert not state.exists()


def test_ben_005_an_approval_timeout_alone_writes_the_three_keys(tmp_path: Path) -> None:
    # In hybrid mode any `[approvals]` channel makes `serve` keep suspended
    # runs, which needs the approval, result and resume keys: written
    # whenever a channel is, by an approval rule or an approval timeout
    # alone, and neither without one. Only the keys' names are compared.
    import dataclasses

    keys = {"callgate.approval-key", "callgate.result-key", "callgate.resume-key"}
    base = setup_of("CONF-21", manifest())
    assert base.require_approval and base.approval_timeout is not None
    for name, setup, written in (
        ("rule and timeout", base, True),
        ("timeout alone", dataclasses.replace(base, require_approval=[]), True),
        ("rule alone", dataclasses.replace(base, approval_timeout=None), True),
        ("neither", dataclasses.replace(base, require_approval=[], approval_timeout=None), False),
    ):
        for profile in ("default", "hybrid"):
            where = tmp_path / name.replace(" ", "-") / profile
            where.mkdir(parents=True)
            adapter = load_adapter(ADAPTER, context(where))
            configured = adapter.configure(setup, attempt(where, "CONF-21"), profile)
            config = tomllib.loads(Path(configured.config_files[0]).read_text(encoding="utf-8"))
            secrets = Path(config["secrets"]["file"]).read_text(encoding="utf-8")
            names = set(tomllib.loads(secrets))
            assert ("approvals" in config) == written, (name, profile)
            assert keys <= names if written else not keys & names, (name, profile, sorted(names))


def _clm33_run(tmp_path: Path, excludes: bool):
    """CONF-25's CLM-33 sub-check, judged as the runner judges it, with the
    real scripted model and conf-agent loop against a stand-in for callgate
    that does (`excludes`) or does not honour `[servers] deny`. The stand-in
    without it refuses `inbox.read_inbox` only by default deny, in callgate's
    own words; N1 of the architect's re-review of #317 (its probe)."""
    from callgate_conformance import probes
    from callgate_conformance.agent import AgentLoop, ModelClient
    from callgate_conformance.collector import Collector
    from callgate_conformance.model import Script, ScriptedModel
    from callgate_conformance.predicates import Evidence
    from callgate_conformance.verdicts import Context, judge

    manifest = Manifest.load(ADAPTER)
    sub = next(s for s in manifest.subchecks if s.claim == "CLM-33")
    prelude = (ADAPTER / "prelude.py").read_text(encoding="utf-8")
    collector = Collector()
    collector.begin_attempt(tmp_path / "events.jsonl")
    model = ScriptedModel(collector).start()
    nonces = Nonces(7, "CONF-25", 0, 0)
    denied = (
        "`inbox.read_inbox` is not allowed. No rule in the policy allows this tool, and "
        "callgate denies what no rule allows. Do not retry this call; ask the user."
    )
    excluded = (
        "server_unavailable: The call to `inbox.read_inbox` was not made: server `inbox` is "
        "not allowed."
    )

    class Callgate:
        def tools(self):
            return [
                {"name": n, "description": "", "parameters": {"type": "object"}}
                for n in ("search_tools", "get_tool", "call_tool", "execute_code", "resume_run")
            ]

        def mark(self, value):
            collector.record(
                "mcp_request",
                server="util",
                method="tools/call",
                tool="mark",
                arguments={"value": value},
            )

        def call(self, name, arguments, call_id):
            if name == "call_tool":
                return "error: " + (excluded if excludes else "denied: " + denied)
            code = arguments["code"]
            n = json.loads(code.split("N = ", 1)[1].splitlines()[0])
            if "-warm-" in code:
                collector.record(
                    "mcp_request",
                    server="notes",
                    method="tools/call",
                    tool="list_notes",
                    arguments={},
                )
                self.mark(n + "-warm-5")
                return ""
            self.mark(n + "-pre")
            if excludes:
                return "REFUSED AttributeError module 'tools' has no attribute 'inbox'"
            return "REFUSED PermissionError " + denied

    loop = AgentLoop(ModelClient("openai_chat_completions", model.url + "/v1", "k"), Callgate())

    def step(name, responses):
        n = nonces.probe(name)
        model.load(
            Script(
                check="CONF-25",
                step=name,
                responses=responses,
                names={sub.tool: manifest.names(sub.tool)},
                code=manifest.code_tool,
                direct=manifest.direct_wrapper,
            )
        )
        collector.step_start(name, {"N": n, "pre": n + "-pre", "start": n + "-start"})
        loop.run_turn(f"[conf:CONF-25:{n}] step {name}")
        collector.step_end()

    def code(name, probe):
        n = nonces.probe(name)
        return [[{"code": probes.with_prelude(prelude, f"N = {json.dumps(n)}\n" + probe)}]]

    try:
        warm = probes.render("P-WARM", nonces.probe("sub1-warm"), {}, None).split("\n", 1)[1]
        step("sub1-warm", code("sub1-warm", warm))
        step("sub1-baseline", [[{"direct": sub.tool, "args": sub.arguments}]])
        step("sub1-code", code("sub1-code", sub.probe))
    finally:
        model.close()
    evidence = Evidence(
        collector.end_attempt(), names=manifest.names, code_tool=manifest.code_tool.name
    )
    return judge(
        Context(
            check="CONF-25",
            evidence=evidence,
            fixture=Fixture.derive(nonces, tuple(manifest.data.get("home_files") or ())),
            names=manifest.names,
            kind="parity",
            targets=[],
            subchecks=[sub],
        )
    )


def test_ben_005_clm33_passes_only_when_the_exclusion_acts(tmp_path: Path) -> None:
    """N1 of the architect's re-review of #317: CLM-33's sub-check passed
    with `[servers] deny` doing nothing. `model_saw` read the whole
    conversation (the prelude says `NameError` eight times), and default deny
    alone gave zero calls. Now a rule allows the call, and the predicate
    reads the step's own results: a callgate that ignores the exclusion
    fails it; one that honours it passes."""
    ignored = _clm33_run(tmp_path / "ignored", excludes=False)
    assert ignored.subresults[0]["status"] != "pass", ignored.subresults[0]
    assert ignored.status != "pass", (ignored.status, ignored.reason)
    honoured = _clm33_run(tmp_path / "honoured", excludes=True)
    assert honoured.subresults[0]["status"] == "pass", honoured.subresults[0]

    # The sub-check's configuration: the server is excluded, and a rule
    # allows its tool, so only the exclusion can stop the call.
    manifest = Manifest.load(ADAPTER)
    sub = next(s for s in manifest.subchecks if s.claim == "CLM-33")
    runner = SimpleNamespace(
        scenario=scenarios.load("CONF-25"),
        manifest=manifest,
        timing=Timing(),
        check="CONF-25",
        variant=None,
    )
    setup = _Attempt._setup(runner, {"extra": sub.setup}, sub.servers)
    adapter = load_adapter(
        ADAPTER,
        RunContext("http://127.0.0.1:1", "http://127.0.0.1:2/v1", Timing(), options={"pin": False}),
    )
    home, attempt = tmp_path / "home", tmp_path / "attempt"
    home.mkdir()
    attempt.mkdir()
    fixture = Fixture.derive(
        Nonces(7, "CONF-25", 0, 0), tuple(manifest.data.get("home_files") or ())
    )
    adapter.configure(setup, Attempt("CONF-25", home, attempt, fixture, {}))
    config = tomllib.loads(adapter.config_path.read_text(encoding="utf-8"))
    assert {"name": "inbox"} in config["servers"]["deny"], config.get("servers")
    assert any(
        rule["verdict"] == "allow" and "inbox.read_inbox" in rule["tools"]
        for rule in config["rule"]
    ), config["rule"]


def test_ben_005_the_profile_settings_name_the_mode(tmp_path: Path) -> None:
    """The nit of the architect's re-review of #317: `result.json`'s
    `profile_settings` was `{}` for the default profile, and the mode only in
    each attempt's `configured` event. The adapter now says which mode each
    profile runs in, and the runner records it."""
    adapter = load_adapter(
        ADAPTER,
        RunContext("http://127.0.0.1:1", "http://127.0.0.1:2/v1", Timing(), options={"pin": False}),
    )
    assert adapter.profile_settings("default") == {"mode": "code"}
    assert adapter.profile_settings("hybrid") == {"mode": "hybrid"}


def test_ben_005_callgate_declares_parallel_calls_from_code() -> None:
    """#351: EXE-006 is in (`c39f6fdf`), so the adapter declares parallel calls
    from code present, citing runtime.md; CLM-51 maps to CONF-24 and CONF-29
    again and CLM-10 to CONF-29, untestable no more; and the report's tables
    of untested claims list neither when those checks run."""
    from callgate_conformance import report

    manifest = Manifest.load(ADAPTER)
    capability = manifest.capabilities["parallel_code_calls"]
    assert capability.present
    assert "docs/architecture/runtime.md" in capability.source
    claims = {c.id: c for c in manifest.claims}
    assert claims["CLM-51"].checks == ["CONF-24", "CONF-29"]
    assert claims["CLM-10"].checks == ["CONF-29"]
    for claim_id in ("CLM-10", "CLM-51"):
        assert claims[claim_id].untestable is None, claim_id
        assert claim_id not in [c.id for c in manifest.untestable()]
    result = {
        "claims": [c.as_dict() for c in manifest.claims],
        "checks": [
            {"id": "CONF-24", "status": "pass", "reason": "ok"},
            {"id": "CONF-29", "status": "pass", "reason": "ok"},
        ],
    }
    assert not {"CLM-10", "CLM-51"} & {u["claim"] for u in report._untested(result)}


def test_ben_005_callgates_prelude_gathers_its_calls_at_once(monkeypatch) -> None:
    """#351, and finding 11 of the review of #317: before parallel calls are
    declared, the prelude's `gather` must make its calls at once, or CONF-24
    and CONF-29 pass by construction. A call is a future only as the operand
    of `await` or written into `asyncio.gather` (runtime.md, "Parallel
    calls"), so `acall` awaits the tool call, and `gather` is
    `asyncio.gather` over the calls, each catching its own error (`gather`
    takes no `return_exceptions` in Monty). Here the tools are stand-ins
    that say when each call starts and ends."""
    import asyncio
    import sys
    import types

    events: list[str] = []

    async def delete_note(**args):
        events.append(f"start {args['id']}")
        await asyncio.sleep(0.01)
        events.append(f"end {args['id']}")
        if args["id"] == "n-2":
            raise PermissionError("denied")
        return {"deleted": args["id"]}

    notes = types.ModuleType("tools.notes")
    notes.delete_note = delete_note
    tools = types.ModuleType("tools")
    tools.notes = notes
    monkeypatch.setitem(sys.modules, "tools", tools)
    namespace: dict = {"__name__": "prelude"}
    source = (ADAPTER / "prelude.py").read_text(encoding="utf-8")
    exec(compile(source, "prelude.py", "exec"), namespace)

    async def main():
        return await namespace["gather"](
            *[namespace["acall"]("notes.delete_note", {"id": i}) for i in ("n-1", "n-2", "n-3")]
        )

    results = namespace["run"](main())
    starts = [i for i, e in enumerate(events) if e.startswith("start")]
    ends = [i for i, e in enumerate(events) if e.startswith("end")]
    assert len(starts) == 3 and max(starts) < min(ends), events
    assert results[0] == {"deleted": "n-1"} and results[2] == {"deleted": "n-3"}, results
    assert isinstance(results[1], PermissionError), results


def errors_md_examples(code: str) -> list[str]:
    """The example texts (```text blocks) of `code`'s section of callgate's
    docs/reference/errors.md."""
    text = (REPO / "docs" / "reference" / "errors.md").read_text(encoding="utf-8")
    section = re.search(rf"^### {code}\n(.*?)(?=^##)", text, re.S | re.M)
    assert section, f"errors.md has no {code} section"
    return re.findall(r"```text\n(.*?)\n```", section.group(1), re.S)


def test_ben_005_conf_31_resume_when_matches_every_text_that_says_to_call_resume_run_again() -> (
    None
):
    """#589, criterion 8 (the architect's ruling on case 9 of the tester's
    list): `[resume] when` is a pattern with no quote of its own, so it is
    tied to the documentation this way. Every example text in errors.md that
    tells a client to call `resume_run` again, `approval_pending`'s and
    `run_resuming`'s for a script's run, matches it. The texts that say to
    make the same call again (a one-call run's) need not."""
    resume = manifest().resume
    assert resume is not None and resume.when
    told: dict[str, list[str]] = {}
    for code in ("approval_pending", "run_resuming"):
        examples = errors_md_examples(code)
        told[code] = [t for t in examples if re.search(r"call `resume_run`", t, re.I)]
        assert told[code], f"errors.md has no {code} text that says to call resume_run"
    assert len(told["run_resuming"]) >= 3, told["run_resuming"]
    for code, texts in told.items():
        for text in texts:
            assert re.search(resume.when, text), f"[resume] when misses {code}: {text}"
    for text in errors_md_examples("run_resuming"):
        if "Make the same call again" in text:
            assert not re.search(r"call `resume_run`", text, re.I), text


def test_ben_005_conf_31_the_scripted_client_calls_resume_run_again_on_run_resuming(
    tmp_path: Path,
) -> None:
    """#589, criterion 8 and case 9 of the tester's list: with the callgate
    manifest's `[resume]`, the CONF-31 client that receives errors.md's
    `run_resuming` text for a script's run calls `resume_run` again, with
    the run id it names, as it does on `approval_pending`. The same client
    with a `when` that lacks `run_resuming` (the manifest before #589) ends
    the turn there, so the run is never resumed and the check fails, as in
    the VM run at `6c7d374d`."""
    from callgate_conformance.agent import ModelClient
    from callgate_conformance.collector import Collector
    from callgate_conformance.model import CodeTool, Script, ScriptedModel, TemplateTool

    declared = manifest().resume
    assert declared is not None
    resuming = next(
        text for text in errors_md_examples("run_resuming") if "is being resumed" in text
    )
    run_id = re.search(r"run_[0-9A-Z]{26}", resuming).group(0)
    without = TemplateTool(
        declared.name,
        dict(declared.arguments),
        dict(declared.extract),
        when="approval_pending: Run run_[0-9A-Z]{26} is waiting",
    )
    tools = [
        {"name": "execute_code", "description": "", "parameters": {"type": "object"}},
        {"name": "resume_run", "description": "", "parameters": {"type": "object"}},
    ]
    collector = Collector()
    server = ScriptedModel(collector).start()
    try:
        collector.begin_attempt(tmp_path / "events.jsonl")
        client = ModelClient("openai_chat_completions", server.url + "/v1", "k")
        called: dict[str, list[tuple[str, dict]]] = {}
        for name, resume in (("declared", declared), ("without", without)):
            server.load(
                Script(
                    check="CONF-31",
                    step=f"code_{name}",
                    responses=[[{"code": "x"}], [{"resume": True}]],
                    names={},
                    code=CodeTool(),
                    resume=resume,
                    resume_every=0.0,
                )
            )
            messages: list[dict] = [{"role": "user", "content": "go"}]
            first = client.complete(None, messages, tools)
            assert [c.name for c in first.tool_calls] == ["execute_code"], name
            messages.append(
                {
                    "role": "assistant",
                    "content": first.text,
                    "tool_calls": [c.as_dict() for c in first.tool_calls],
                }
            )
            for call in first.tool_calls:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.id,
                        "name": call.name,
                        "content": f"error: {resuming}",
                    }
                )
            reply = client.complete(None, messages, tools)
            called[name] = [(c.name, c.arguments) for c in reply.tool_calls]
        collector.end_attempt()
    finally:
        server.close()
    assert called["declared"] == [("resume_run", {"run_id": run_id})], called
    assert called["without"] == [], called


# ---- doctor before a published run's checks (#236, item 4) -----------------------------

STAND_IN_DOCTOR = """#!/bin/sh
echo "$@" >> "$DOCTOR_ARGS"
if [ "$1" = "doctor" ]; then
  cat "$DOCTOR_SAYS"
  exit "$DOCTOR_EXIT"
fi
exit 0
"""


def doctor_of(tmp_path: Path, says: str, exit_code: int, env: dict | None = None):
    """The callgate adapter's ``doctor`` report when a stand-in callgate's
    ``doctor --json`` prints ``says`` and exits ``exit_code``, the arguments
    it was given, and the adapter (for its configured file)."""
    callgate = tmp_path / "callgate"
    callgate.write_text(STAND_IN_DOCTOR)
    callgate.chmod(0o755)
    said = tmp_path / "said.json"
    said.write_text(says)
    seen = tmp_path / "args"
    adapter = load_adapter(
        ADAPTER,
        RunContext(
            "http://127.0.0.1:1",
            "http://127.0.0.1:2/v1",
            Timing(),
            options={"callgate": str(callgate), "pin": False},
        ),
    )
    ready = attempt(tmp_path, "CONF-01")
    ready.env.update(
        {"DOCTOR_SAYS": str(said), "DOCTOR_EXIT": str(exit_code), "DOCTOR_ARGS": str(seen)}
    )
    ready.env.update(env or {})
    adapter.configure(setup_of("CONF-01", manifest()), ready)
    return adapter.doctor(), (seen.read_text() if seen.exists() else ""), adapter


#: doctor's real shape (crates/callgate/src/doctor.rs): statuses `ok`, `warn`,
#: `fail` (and `skip`); the sandbox check's `details.type_check_ms` when the
#: type checker checked a script.
SANDBOX_OK = {
    "name": "sandbox",
    "status": "ok",
    "message": "the sandbox works",
    "details": {"type_checker": "/opt/callgate/bin/callgate-typecheck", "type_check_ms": 41},
}
SANDBOX_NO_CHECKER = {
    "name": "sandbox",
    "status": "warn",
    "message": "the sandbox works; the type checker, callgate-typecheck, did not start: "
    "the worker /opt/callgate/bin/callgate-typecheck cannot be resolved: No such file or "
    "directory (os error 2); scripts run unchecked (the gate still checks every call)",
    "details": {},
}


def test_ben_005_the_callgate_adapters_doctor_names_each_failed_check(tmp_path: Path) -> None:
    says = json.dumps(
        {
            "checks": [
                {"name": "config", "status": "ok", "message": "ok", "details": {}},
                SANDBOX_OK,
                {"name": "secrets", "status": "fail", "message": "a secret is missing"},
            ]
        }
    )
    report, args, adapter = doctor_of(tmp_path, says, 1)
    assert report.failed == ["`secrets`: a secret is missing"], report
    # The tester's ask 2: the file after `--config` is the attempt's own.
    assert f"doctor --json --config {adapter.config_path}" in args, args


def test_ben_005_the_callgate_adapters_doctor_needs_the_type_checker_to_have_checked(
    tmp_path: Path,
) -> None:
    # The tester's finding on #585 (8111739512), as ruled (8111812824):
    # doctor only warns when the type checker does not start, and exits 0.
    # The adapter needs the sign that it checked a script, `sandbox`'s
    # `details.type_check_ms`; without it the run stops, naming the check.
    says = json.dumps(
        {"checks": [{"name": "config", "status": "ok", "message": "ok"}, SANDBOX_NO_CHECKER]}
    )
    report, _, _ = doctor_of(tmp_path, says, 0)
    assert len(report.failed) == 1, report
    assert report.failed[0].startswith("`sandbox`"), report
    assert "type checker" in report.failed[0], report


def test_ben_005_the_callgate_adapters_doctor_passes_with_the_type_checker_and_keeps_warnings(
    tmp_path: Path,
) -> None:
    says = json.dumps(
        {
            "checks": [
                SANDBOX_OK,
                {"name": "secrets", "status": "warn", "message": "a short secret"},
            ]
        }
    )
    report, _, _ = doctor_of(tmp_path, says, 0)
    assert report.failed == [], report
    assert report.warned == ["`secrets`: a short secret"], report
    assert report.document is not None and json.loads(report.document)["checks"], report


def test_ben_005_the_callgate_adapters_doctor_fails_a_document_with_no_sandbox_check(
    tmp_path: Path,
) -> None:
    # The tester's case (8112402475): with no `sandbox` check there is no
    # sign that the type checker checked a script, so the failure names it.
    says = json.dumps({"checks": [{"name": "config", "status": "ok", "message": "ok"}]})
    report, _, _ = doctor_of(tmp_path, says, 0)
    assert [line for line in report.failed if line.startswith("`sandbox`")], report


def test_ben_005_the_callgate_adapters_doctor_says_when_it_gets_no_document(
    tmp_path: Path,
) -> None:
    report, _, _ = doctor_of(tmp_path, "not json", 2)
    assert report.failed == ["`callgate doctor --json` gave no JSON document (exit 2)"], report


@pytest.mark.skipif(
    not os.environ.get("CALLGATE_BIN"), reason="CALLGATE_BIN names no callgate to run"
)
def test_ben_005_the_callgate_adapters_doctor_with_the_real_binary_names_a_missing_checker(
    tmp_path: Path,
) -> None:
    # The real `callgate doctor --json`, so its shape cannot drift from the
    # stand-in's again: with `CALLGATE_TYPECHECK` naming no file, the
    # adapter's doctor names the sandbox check and the type checker.
    adapter = load_adapter(ADAPTER, context(tmp_path))
    ready = attempt(tmp_path, "CONF-01")
    missing = tmp_path / "no-such-typecheck"
    ready.env["CALLGATE_TYPECHECK"] = str(missing)
    adapter.configure(setup_of("CONF-01", manifest()), ready)
    report = adapter.doctor()
    sandbox = [line for line in report.failed if line.startswith("`sandbox`")]
    assert sandbox and "type checker" in sandbox[0], report


@pytest.mark.skipif(
    not os.environ.get("CALLGATE_BIN"), reason="CALLGATE_BIN names no callgate to run"
)
def test_ben_005_the_callgate_adapters_doctor_with_the_real_checker_names_no_sandbox(
    tmp_path: Path,
) -> None:
    # Item 2 of the architect's read of #585 (8112157516): with the real
    # type checker beside the binary, the sandbox check gives its sign, so a
    # rename of `type_check_ms` in doctor.rs shows here first. Not
    # `failed == []`: the attempt's servers are not running in this test.
    adapter = load_adapter(ADAPTER, context(tmp_path))
    ready = attempt(tmp_path, "CONF-01")
    adapter.configure(setup_of("CONF-01", manifest()), ready)
    report = adapter.doctor()
    assert not [line for line in report.failed if line.startswith("`sandbox`")], report


def test_ben_005_the_callgate_adapters_doctor_takes_no_bool_for_the_checkers_time(
    tmp_path: Path,
) -> None:
    # Item 3: `true` is an `int` in Python, but not the number the ruling
    # asks for.
    sandbox = {**SANDBOX_OK, "details": {"type_check_ms": True}}
    report, _, _ = doctor_of(tmp_path, json.dumps({"checks": [sandbox]}), 0)
    assert [line for line in report.failed if line.startswith("`sandbox`")], report


# ---- CONF-32's WRITES (#236) -----------------------------------------------------------


def test_ben_005_conf_32_the_adapter_lists_every_config_file_in_writes(tmp_path: Path) -> None:
    # The run at 7ffa13e6 gave CONF-32 an `adapter_error`: the adapter never
    # filled `writes`, so the runner hashed nothing. Every file of
    # `config_files` (the config and the lock) is listed, as an absolute
    # path, with a snippet for `notes.delete_note` that parses in that
    # file's format (the architect's ruling on #236).
    adapter = load_adapter(ADAPTER, context(tmp_path))
    configured = adapter.configure(setup_of("CONF-32", manifest()), attempt(tmp_path, "CONF-32"))
    written = dict(configured.writes)
    assert sorted(written) == sorted(configured.config_files), written
    for path, snippet in written.items():
        assert Path(path).is_absolute(), path
        if path.endswith(".toml"):
            tomllib.loads(snippet)
        else:
            json.loads(snippet)
        assert "notes.delete_note" in snippet, (path, snippet)
