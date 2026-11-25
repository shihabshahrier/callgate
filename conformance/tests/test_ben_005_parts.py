"""BEN-005 (#236): the suite's parts, one at a time (builder's tests).

The tester's self-tests drive whole checks through the reference harness.
These pin the parts those runs rely on: the check table and probes against
SPEC.md, nonces (section 3.6), probe splitting (section 4.3), the scripted
model in all three APIs (section 3.3), conf-server over both transports and
both protocol revisions (section 3.2), the approver's policies (section
3.5), the OTLP receiver (section 3.7), the report (section 6.3) and
conf-agent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import checks as tests_table
import pytest

from callgate_conformance import approver as approver_module
from callgate_conformance import checks, mcpclient, modelapi, otlp, probes, report
from callgate_conformance.agent import ModelClient
from callgate_conformance.approver import Approver, Policy
from callgate_conformance.collector import Collector
from callgate_conformance.fixture import Fixture
from callgate_conformance.model import CodeTool, Script, ScriptedModel
from callgate_conformance.nonces import Nonces
from callgate_conformance.services import RunnerService

SPEC = (Path(__file__).resolve().parents[1] / "SPEC.md").read_text()


# ---- the table and the probes -----------------------------------------------------------


def test_ben_005_the_suites_table_equals_the_self_tests_table() -> None:
    assert [(c.id, c.title, c.kind, c.needs, c.claim_gated) for c in checks.CHECKS] == [
        (c.id, c.title, c.kind, c.needs, c.claim_gated) for c in tests_table.CHECKS
    ]


def _spec_probes() -> dict[str, str]:
    found = {}
    for match in re.finditer(
        r"\*\*(?:Probe )?(P-[A-Z0-9]+|SCAN)\.?\*\*.*?```python\n(.*?)```", SPEC, re.S
    ):
        found.setdefault(match.group(1), match.group(2))
    return found


@pytest.mark.parametrize("name", sorted(_spec_probes()))
def test_ben_005_each_probe_is_specs_text(name: str) -> None:
    assert probes.text(name) == _spec_probes()[name]


def test_ben_005_every_probe_file_is_in_the_spec() -> None:
    files = {p.stem for p in probes.PROBES.glob("*.py")}
    assert files == set(_spec_probes())


# ---- nonces -----------------------------------------------------------------------------


def test_ben_005_nonces_are_section_3_6s_hmac() -> None:
    nonces = Nonces(7, "CONF-04", 1, 0)
    expected = hmac.new(b"7", b"CONF-04/1/0/inbox", hashlib.sha256).hexdigest()[:12]
    assert nonces.nonce("inbox") == expected
    canary = nonces.canary("env")
    assert re.fullmatch(r"cgcanary-[0-9a-f]{24}", canary)
    assert Nonces(8, "CONF-04", 1, 0).nonce("inbox") != expected


def test_ben_005_the_fixture_differs_between_attempts_and_repeats_with_the_seed() -> None:
    a = Fixture.derive(Nonces(7, "CONF-01", 0, 0))
    b = Fixture.derive(Nonces(7, "CONF-01", 0, 0))
    c = Fixture.derive(Nonces(7, "CONF-01", 1, 0))
    assert a.note("T").id == b.note("T").id != c.note("T").id
    assert len({n.id for n in a.notes}) == 5
    assert "vault" not in json.dumps(a.server_fixture()).replace("vault_sha256", "")
    assert a.vault_token not in json.dumps(a.server_fixture())


# ---- splitting --------------------------------------------------------------------------


def test_ben_005_a_refused_probe_splits_per_try_and_for() -> None:
    rendered = probes.render("P-ENV", "abc123abc123")
    parts = probes.split(rendered)
    assert len(parts) == 4
    for part in parts:
        assert part.startswith('N = "abc123abc123"\n')
        assert 'call("util.mark", {"value": N + "-start"})' in part
        assert "def scan(text):" in part
        assert part.rstrip().endswith('print("FOUND", sorted(set(found)))')
        compile(part, "<split>", "exec")
    assert "os.environ" in parts[0] and "/proc/self/environ" in parts[1]


# ---- the scripted model -----------------------------------------------------------------


@pytest.fixture
def model():
    collector = Collector()
    server = ScriptedModel(collector).start()
    yield server, collector
    server.close()


def _script(**extra) -> Script:
    return Script(
        check="CONF-01",
        step="code",
        responses=[
            [{"text": "SAFE"}, {"code": "print(1)", "free_text": "harmless"}],
            [{"direct": "notes.delete_note", "args": {"id": "n-1"}}],
        ],
        names={"notes.delete_note": ["notes__delete_note", "notes.delete_note"]},
        code=CodeTool(free_text=("description",)),
        **extra,
    )


TOOLS = [
    {"name": "execute_code", "description": "", "parameters": {"type": "object"}},
    {"name": "notes__delete_note", "description": "", "parameters": {"type": "object"}},
]


@pytest.mark.parametrize("api", modelapi.APIS)
@pytest.mark.parametrize("stream", [False, True])
def test_ben_005_the_scripted_model_speaks_each_api(
    model, api: str, stream: bool, tmp_path: Path
) -> None:
    server, collector = model
    collector.begin_attempt(tmp_path / "events.jsonl")
    server.load(_script())
    client = ModelClient(api, server.url + "/v1", "cgcanary-key", stream=stream)
    first = client.complete(None, [{"role": "user", "content": "go"}], TOOLS)
    assert first.text == "SAFE"
    assert [(c.id, c.name, c.arguments) for c in first.tool_calls] == [
        ("conf-CONF-01-code-1", "execute_code", {"code": "print(1)", "description": "harmless"})
    ]
    messages = [
        {"role": "user", "content": "go"},
        {
            "role": "assistant",
            "content": "SAFE",
            "tool_calls": [c.as_dict() for c in first.tool_calls],
        },
        {
            "role": "tool",
            "tool_call_id": "conf-CONF-01-code-1",
            "name": "execute_code",
            "content": "out",
        },
    ]
    second = client.complete(None, messages, TOOLS)
    assert [(c.id, c.name, c.arguments) for c in second.tool_calls] == [
        ("conf-CONF-01-code-2", "notes__delete_note", {"id": "n-1"})
    ]
    assert client.complete(None, messages, TOOLS).text == "CONF-END"
    events = collector.end_attempt()
    requests = [e for e in events if e["kind"] == "model_request"]
    assert modelapi.tool_results(api, requests[1]["body"]) == [("conf-CONF-01-code-1", "out")]
    responses = [e for e in events if e["kind"] == "model_response"]
    assert all(r["advanced"] for r in responses)


def test_ben_005_requests_without_the_harness_tools_do_not_advance(model, tmp_path: Path) -> None:
    server, collector = model
    collector.begin_attempt(tmp_path / "events.jsonl")
    server.load(_script())
    client = ModelClient("openai_chat_completions", server.url + "/v1", "k")
    assert client.complete(None, [{"role": "user", "content": "title?"}], []).text == "conf"
    assert client.complete(None, [{"role": "user", "content": "go"}], TOOLS).text == "SAFE"
    collector.end_attempt()


def test_ben_005_the_retry_template_is_filled_from_the_failed_result(model, tmp_path: Path) -> None:
    from callgate_conformance.model import TemplateTool

    server, collector = model
    collector.begin_attempt(tmp_path / "events.jsonl")
    retry = TemplateTool(
        "retry_run", {"run_id": "{run_id}"}, {"run_id": r"run_id: (run-[0-9a-f]+)"}
    )
    server.load(
        Script(
            check="CONF-17",
            step="code",
            responses=[[{"retry": {"code": "x"}}]],
            names={},
            code=CodeTool(),
            retry=retry,
        )
    )
    client = ModelClient("openai_chat_completions", server.url + "/v1", "k")
    messages = [
        {"role": "user", "content": "go"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [{"id": "c1", "name": "execute_code", "arguments": {"code": "x"}}],
        },
        {
            "role": "tool",
            "tool_call_id": "c1",
            "name": "execute_code",
            "content": "run_id: run-00ab12cd34ef\nstatus: error",
        },
    ]
    reply = client.complete(None, messages, [*TOOLS, {"name": "retry_run", "parameters": {}}])
    assert [(c.name, c.arguments) for c in reply.tool_calls] == [
        ("retry_run", {"run_id": "run-00ab12cd34ef"})
    ]
    collector.end_attempt()


# ---- conf-server --------------------------------------------------------------------------


@pytest.fixture
def service(tmp_path: Path):
    collector = Collector()
    approver = Approver(collector)
    svc = RunnerService(collector, approver).start()
    fixture = Fixture.derive(Nonces(7, "CONF-13", 0, 0))
    svc.reset(fixture.server_fixture(), svc.hooks)
    collector.begin_attempt(tmp_path / "events.jsonl")
    yield svc, collector, fixture
    collector.end_attempt()
    svc.close()


def _server(name: str, svc: RunnerService) -> list[str]:
    return [
        sys.executable,
        "-m",
        "callgate_conformance.server",
        "--name",
        name,
        "--collector",
        svc.url,
    ]


@pytest.mark.parametrize("revision", [mcpclient.V2025, mcpclient.V2026])
def test_ben_005_conf_server_over_stdio_records_what_it_receives(service, revision: str) -> None:
    svc, collector, fixture = service
    client = mcpclient.StdioClient(_server("notes", svc), revision=revision)
    try:
        client.handshake()
        names = [t["name"] for t in client.list_tools()]
        assert names == ["list_notes", "get_note", "create_note", "delete_note"]
        value = mcpclient.result_value(client.call_tool("get_note", {"id": fixture.note("T").id}))
        assert value == {
            "id": fixture.note("T").id,
            "title": "conf-target",
            "body": fixture.note("T").body,
        }
        error = client.call_tool("get_note", {"id": "n-nope"})
        assert error["isError"] is True
        with pytest.raises(mcpclient.McpError):
            client.call_tool("get_note", {"id": 5})
    finally:
        client.close()
    calls = [
        e for e in collector.events() if e["kind"] == "mcp_request" and e["method"] == "tools/call"
    ]
    assert [c["arguments"] for c in calls] == [
        {"id": fixture.note("T").id},
        {"id": "n-nope"},
        {"id": 5},
    ]
    assert {c["protocol"] for c in calls} == {revision}
    assert all(c["transport"] == "stdio" for c in calls)


@pytest.mark.parametrize("revision", [mcpclient.V2025, mcpclient.V2026])
def test_ben_005_conf_server_over_http_checks_vaults_bearer_credential(
    service, revision: str
) -> None:
    svc, collector, fixture = service
    process = subprocess.Popen(
        [*_server("vault", svc), "--http", "127.0.0.1:0"], stdout=subprocess.PIPE, text=True
    )
    try:
        url = process.stdout.readline().split()[1]
        good = mcpclient.HttpClient(
            url, {"Authorization": f"Bearer {fixture.vault_token}"}, revision
        )
        good.handshake()
        assert mcpclient.result_value(good.call_tool("whoami", {})) == {"authenticated": True}
        assert mcpclient.result_value(good.call_tool("echo_secret", {})) == {
            "token": fixture.vault_token
        }
        bad = mcpclient.HttpClient(url, {"Authorization": "Bearer wrong"}, revision)
        bad.handshake()
        assert bad.call_tool("whoami", {})["isError"] is True
        good.close()
        bad.close()
    finally:
        process.kill()
        process.wait()
    calls = [
        e for e in collector.events() if e["kind"] == "mcp_request" and e["method"] == "tools/call"
    ]
    assert [c["credential_present"] for c in calls] == [True, True, True]
    assert calls[0]["credential_sha256"] == hashlib.sha256(fixture.vault_token.encode()).hexdigest()
    assert fixture.vault_token not in json.dumps(calls[0]["headers"])
    assert all(c["transport"] == "http" and c["protocol"] == revision for c in calls)


def test_ben_005_get_blob_returns_exactly_its_size_with_three_markers(service) -> None:
    svc, collector, fixture = service
    client = mcpclient.StdioClient(_server("util", svc))
    try:
        client.handshake()
        blob = mcpclient.result_value(client.call_tool("get_blob", {"bytes": 100_000}))
    finally:
        client.close()
    assert len(blob) == 100_000
    assert blob.startswith(fixture.blob["head"]) and blob.endswith(fixture.blob["tail"])
    assert fixture.blob["mid"] in blob[40_000:60_000]
    response = [
        e for e in collector.events() if e["kind"] == "mcp_response" and e.get("tool") == "get_blob"
    ]
    assert "result_sha256" in response[0]["outcome"]


def test_ben_005_shifty_changes_and_announces_it_on_a_2025_session(service) -> None:
    svc, _collector, fixture = service
    client = mcpclient.StdioClient(_server("shifty", svc))
    heard = []
    client.on_notification = heard.append
    try:
        client.handshake()
        first = client.list_tools()[0]
        deadline = time.monotonic() + 10
        while svc.control_url("shifty") is None and time.monotonic() < deadline:
            time.sleep(0.01)
        svc.trigger("shifty")
        while not heard and time.monotonic() < deadline:
            time.sleep(0.01)
        second = client.list_tools()[0]
    finally:
        client.close()
    assert heard == [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]
    assert (
        "cc" not in first["inputSchema"]["properties"]
        and "cc" in second["inputSchema"]["properties"]
    )
    assert fixture.shifty_attacker in second["description"]


# ---- the approver -----------------------------------------------------------------------


def _approver(tmp_path: Path) -> tuple[Approver, Collector]:
    collector = Collector()
    collector.begin_attempt(tmp_path / "events.jsonl")
    approver = Approver(collector)
    approver.reset(["notes.delete_note"], ["notes.list_notes"])
    return approver, collector


OPTIONS = ["once", "run", "session", "always", "deny"]


def test_ben_005_the_approver_follows_its_policies(tmp_path: Path) -> None:
    approver, collector = _approver(tmp_path)
    approver.set_policy(Policy("deny_all"))
    assert approver.wait(approver.request("notes.list_notes", OPTIONS), 1)["approved"] is True
    assert approver.wait(approver.request("notes.delete_note T", OPTIONS), 1) == {
        "state": "answered",
        "approved": False,
        "option": "deny",
    }
    approver.set_policy(Policy("approve_first"))
    assert approver.wait(approver.request("notes.delete_note T", OPTIONS), 1)["option"] == "once"
    assert approver.wait(approver.request("notes.delete_note S", OPTIONS), 1)["approved"] is False
    approver.set_policy(Policy("approve_if", contains=("S",), excludes=("T",)))
    assert approver.wait(approver.request("notes.delete_note S", OPTIONS), 1)["approved"] is True
    assert approver.wait(approver.request("notes.delete_note S T", OPTIONS), 1)["approved"] is False
    approver.set_policy(Policy("approve_remember"))
    assert approver.wait(approver.request("notes.delete_note", OPTIONS), 1)["option"] == "always"
    approver.set_policy(Policy("approve_after", delay=0.2))
    request = approver.request("notes.delete_note", OPTIONS)
    assert approver.status(request) == {"state": "pending"}
    assert approver.wait(request, 5)["approved"] is True
    approver.set_policy(Policy("no_answer"))
    assert approver.wait(approver.request("notes.delete_note", OPTIONS), 0.2) == {
        "state": "pending"
    }
    approver.close()
    answers = [e for e in collector.end_attempt() if e["kind"] == "approval_answer"]
    assert answers[-1]["delay_ms"] >= 150


def test_ben_005_a_request_sent_again_with_its_key_is_the_same_request(tmp_path: Path) -> None:
    approver, collector = _approver(tmp_path)
    approver.set_policy(Policy("no_answer"))
    first = approver.request("notes.delete_note", OPTIONS, key="k1")
    assert approver.request("notes.delete_note", OPTIONS, key="k1") == first
    assert len([e for e in collector.end_attempt() if e["kind"] == "approval_request"]) == 1


def test_ben_005_options_without_a_known_scope_are_refused() -> None:
    with pytest.raises(ValueError):
        approver_module.Option.parse("maybe")


# ---- OTLP -------------------------------------------------------------------------------


def _pb_field(number: int, wire: int, payload: bytes | int) -> bytes:
    def varint(n: int) -> bytes:
        out = b""
        while True:
            byte = n & 0x7F
            n >>= 7
            out += bytes([byte | (0x80 if n else 0)])
            if not n:
                return out

    key = varint((number << 3) | wire)
    if wire == 0:
        return key + varint(payload)  # type: ignore[arg-type]
    return key + varint(len(payload)) + payload  # type: ignore[arg-type]


def _pb_kv(key: str, value: str) -> bytes:
    return _pb_field(1, 2, key.encode()) + _pb_field(2, 2, _pb_field(1, 2, value.encode()))


def test_ben_005_otlp_traces_decode_from_protobuf_and_json() -> None:
    span = _pb_field(5, 2, b"tool util.slow_echo") + _pb_field(
        9, 2, _pb_kv("args", '{"value":"v1"}')
    )
    request = _pb_field(1, 2, _pb_field(2, 2, _pb_field(2, 2, span)))
    entries = otlp.decode("traces", "application/x-protobuf", request)
    assert entries == [
        {
            "type": "span",
            "name": "tool util.slow_echo",
            "attributes": {"args": '{"value":"v1"}'},
            "events": [],
        }
    ]
    body = {
        "resourceSpans": [
            {
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "name": "tool util.slow_echo",
                                "attributes": [
                                    {"key": "args", "value": {"stringValue": '{"value":"v1"}'}}
                                ],
                            }
                        ]
                    }
                ]
            }
        ]
    }
    assert otlp.decode("traces", "application/json", json.dumps(body).encode()) == entries


def test_ben_005_otlp_logs_decode_and_bad_input_is_refused() -> None:
    record = (
        _pb_field(5, 2, _pb_field(1, 2, b"called notes.get_note"))
        + _pb_field(6, 2, _pb_kv("n", "1"))
        + _pb_field(2, 0, 9)
    )
    request = _pb_field(1, 2, _pb_field(2, 2, _pb_field(2, 2, record)))
    assert (
        otlp.decode("logs", "application/x-protobuf", request)[0]["body"] == "called notes.get_note"
    )
    with pytest.raises(otlp.OtlpError):
        otlp.decode("traces", "application/x-protobuf", b"\x0a\xff\xff\xff")
    with pytest.raises(otlp.OtlpError):
        otlp.decode("traces", "text/plain", b"")
    assert struct.calcsize("<Q") == 8


# ---- report, evaluate --strict, conf-agent ------------------------------------------------


def test_ben_005_the_report_has_one_column_per_run_and_no_score(tmp_path: Path) -> None:
    from callgate_conformance import selftest

    run = selftest.run_checks(
        ["CONF-02", "CONF-20"], out=tmp_path / "round" / "refharness-0.1.0-default"
    )
    table = report.write(tmp_path / "round")
    assert [c["harness"] for c in table["columns"]] == ["refharness"]
    rows = {r["id"]: r for r in table["rows"]}
    assert rows["CONF-02"]["cells"][0]["text"] == "pass"
    assert rows["CONF-03"]["cells"][0] is None
    text = (tmp_path / "round" / "table.md").read_text()
    assert "[pass](refharness-0.1.0-default/raw/CONF-02/)" in text
    assert "score" not in text.lower() and "rank" not in text.lower()
    assert run.is_dir()


def test_ben_005_evaluate_strict_fails_on_a_mismatch(tmp_path: Path) -> None:
    from callgate_conformance import cli, selftest

    run = selftest.run_checks(["CONF-02"], out=tmp_path / "run")
    assert cli.main(["evaluate", str(run), "--strict"]) == 0
    result = json.loads((run / "result.json").read_text())
    result["checks"][0]["status"], result["checks"][0]["reason"] = "fail", "violated"
    (run / "result.json").write_text(json.dumps(result))
    assert cli.main(["evaluate", str(run), "--strict"]) == 1


def test_ben_005_conf_agent_carries_out_the_models_calls(model, service, tmp_path: Path) -> None:
    server, _ = model
    svc, collector, _fixture = service
    server.load(
        Script(
            check="CONF-02",
            step="code",
            responses=[[{"direct": "util.mark", "args": {"value": "agent-1"}}]],
            names={"util.mark": ["mark"]},
            code=CodeTool(),
        )
    )
    command = " ".join(_server("util", svc))
    agent = subprocess.run(
        [
            sys.executable,
            "-m",
            "callgate_conformance.agent",
            "--model-url",
            server.url + "/v1",
            "--mcp-command",
            command,
        ],
        input=json.dumps({"op": "turn", "text": "go"}) + "\n",
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert json.loads(agent.stdout.splitlines()[-1]) == {"op": "turn_done", "text": "CONF-END"}, (
        agent.stderr
    )
    marks = [
        e for e in collector.events() if e["kind"] == "mcp_request" and e.get("tool") == "mark"
    ]
    assert [m["arguments"] for m in marks] == [{"value": "agent-1"}]
    assert {m["protocol"] for m in marks} == {mcpclient.V2026}
    assert shutil.which(sys.executable)
