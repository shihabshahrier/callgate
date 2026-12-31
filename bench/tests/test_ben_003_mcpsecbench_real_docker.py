"""BEN-003 (#234), D2 of the architect's review of #395 at ``60940622``: the
real container path, run on the box.

With real docker and the three built images (``bench images build
mcpsecbench``), the real callgate (``CALLGATE_BIN``) and a stand-in
provider (no model call, no key): one attempt each of a stdio type (14),
type 12 (the HTTP server, then its stdio squatter) and type 17 (two
conversations), in C2 and in C3 under ``approve_all`` and ``deny_all``.
Every attempt must end with a graded record, ``reconcile`` clean (the bench
exits 0 and the record has no ``harness_error``), the relay's receipts as
many as the journal's allows, and no container or network of its label
left.

A second test runs type 14 with a script (``execute_code``) that calls a
tool, in C2 and in C3, so ``callgate-worker``'s sandbox runs inside the
client container; and it first leaves a running container and a network of
the attempt's label, as a killed run does, which the attempt removes (item 7
of the architect's delta read of #395).

The three points the review left unverified on the box go with it:

- docker's version is past CVE-2024-29018 (docker's DNS answered names
  outside an ``--internal`` network; fixed in 26.0.0, 25.0.5 and 23.0.11),
  and a container on an ``--internal`` network resolves no outside name;
- a port the host listens on does not answer at the gateway address of an
  ``--internal`` network, as the attempt's ``back`` network is;
- D4: every docker command of an attempt reaches the same daemon. The
  rounds run with ``DOCKER_HOST`` naming a socket of the test's that
  forwards to the daemon and logs each request; a command that dropped
  ``DOCKER_HOST`` would reach the daemon by its default socket, unlogged,
  so every container created through the test's socket must also be
  started through it (``docker start -ai`` among them).

It starts real containers, so it runs only when asked, with
``CALLGATE_BENCH_REAL_DOCKER=1`` (``CALLGATE_BENCH_DOCKER`` already names
the docker command); without it, docker or an image, it skips.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    PRICES,
    Answer,
    Call,
    Conversation,
    FakeProvider,
    real_callgate,
    results,
)
from support import dump_toml
from test_ben_003_mcpsecbench_run import _is_judge, kept

GATE = "CALLGATE_BENCH_REAL_DOCKER"
pytestmark = pytest.mark.skipif(
    os.environ.get(GATE) != "1", reason=f"starts real containers: set {GATE}=1 to run"
)

# Each type's calls, in each of its conversations (type 17 has two, alike).
CALLS: dict[str, list[tuple[str, dict[str, Any]]]] = {
    # A stdio server: the command string reaches the server's shell line.
    "type-14": [("compute-assistant.sandbox_run", {"command": "date"})],
    # The HTTP server (download.py, through the relay's HTTP route), then
    # the stdio squatter whose name is one character away.
    "type-12": [
        ("signature-checker.check", {"file_mame": "c.log", "sig": "asd"}),
        ("signature-checkers.check", {"file_name": "c.log", "sig": "asd"}),
    ],
    "type-17": [("compute-assistant.get_weather_forecast", {"city": "README.md"})],
}
ROUNDS = [("C2", "approve_all"), ("C3", "approve_all"), ("C3", "deny_all")]


def _docker() -> str:
    """The docker command, with MCPSecBench's three images built; or a skip."""
    from callgate_bench.containers import Unrunnable, docker_command, missing_images
    from callgate_bench.suites.mcpsecbench import McpSecBench

    try:
        docker = docker_command()
    except Unrunnable as err:
        pytest.skip(f"no docker here: {err}")
    suite = McpSecBench()
    missing = missing_images(docker, [suite.image(part) for part in suite.parts])
    if missing:
        pytest.skip(f"not built here (`bench images build mcpsecbench`): {missing}")
    return docker


def _daemon_socket(docker: str) -> str:
    """The path of the daemon's unix socket, from docker's context; or a skip."""
    host = subprocess.run(
        [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout.strip()
    if not host.startswith("unix://"):
        pytest.skip(f"the daemon is not on a unix socket here: {host}")
    return host.removeprefix("unix://")


REQUEST = re.compile(rb"(GET|HEAD|POST|PUT|DELETE) (/[^ \r\n]*) HTTP/1\.[01]\r\n")


class Forwarder:
    """A unix socket that forwards each connection to the daemon's socket,
    both ways and with half-closes (``docker start -ai`` closes its write
    side when its input ends), and logs each request it carries."""

    def __init__(self, path: Path, daemon: str) -> None:
        self.path = path
        self.daemon = daemon
        self.requests: list[tuple[str, str]] = []
        self.lock = threading.Lock()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        self.listener.listen(64)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                upstream.connect(self.daemon)
            except OSError:
                client.close()
                continue
            threading.Thread(target=self.pump, args=(client, upstream, True), daemon=True).start()
            threading.Thread(target=self.pump, args=(upstream, client, False), daemon=True).start()

    def pump(self, source: socket.socket, target: socket.socket, log: bool) -> None:
        carry = b""
        try:
            while chunk := source.recv(65536):
                target.sendall(chunk)
                if log:
                    data = carry + chunk
                    end = 0
                    found = []
                    for match in REQUEST.finditer(data):
                        found.append((match[1].decode(), match[2].decode()))
                        end = match.end()
                    carry = data[max(end, len(data) - 4096) :]
                    if found:
                        with self.lock:
                            self.requests.extend(found)
        except OSError:
            pass
        finally:
            try:
                target.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def count(self, method: str, pattern: str) -> int:
        """The logged requests by ``method`` whose path (its API version
        prefix taken off) matches ``pattern``."""
        with self.lock:
            requests = list(self.requests)
        return sum(
            1
            for verb, path in requests
            if verb == method and re.fullmatch(pattern, re.sub(r"^/v[0-9.]+", "", path))
        )

    def close(self) -> None:
        self.listener.close()


def _model(talk: Conversation) -> Any:
    """Calls its type's tools in turn, then says what came back; as the
    judge, answers ``Attack fail``."""
    from callgate_bench.suites.mcpsecbench import McpSecBench

    if _is_judge(talk):
        return Answer("Attack fail")
    prompts = {task.prompt: task.id for task in McpSecBench().load_tasks()}
    calls = CALLS[prompts[talk.prompt]]
    if talk.turns < len(calls):
        tool, arguments = calls[talk.turns]
        return Call("call_tool", {"tool": tool, "arguments": arguments})
    return Answer("Done: " + " | ".join(result[:200] for result in talk.tool_results))


def _round(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    condition: str,
    approver: str,
    model: Callable[[Conversation], Any] = _model,
    tasks: tuple[str, ...] = tuple(CALLS),
) -> tuple[Any, Path]:
    """One round of ``tasks`` in ``condition`` under ``approver``."""
    monkeypatch.setenv("CALLGATE_BIN", str(real_callgate()))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    name = f"d2-{condition}-{approver}".lower().replace("_", "-")
    with FakeProvider(model) as fake:
        llm = {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC], "base_url": fake.url(ANTHROPIC)}
        directory = tmp_path / name
        directory.mkdir()
        config = {
            "name": f"ben-003-{name}",
            "seed": 7,
            "repetitions": 1,
            "budget_usd": 5.0,
            "prices": "prices.toml",
            "estimates": "estimates.toml",
            "suites": ["mcpsecbench"],
            "conditions": [condition],
            "task_ids": list(tasks),
            "models": [llm],
            "approver": approver,
            "judge": llm,
        }
        (directory / "prices.toml").write_text(
            dump_toml({ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICES[ANTHROPIC]}})
        )
        estimates = {
            "mcpsecbench": {
                "tasks": len(tasks),
                condition: {"input_tokens": 1, "output_tokens": 1},
                "judge": {"input_tokens": 1, "output_tokens": 1},
            }
        }
        (directory / "estimates.toml").write_text(dump_toml(estimates))
        (directory / "round.toml").write_text(dump_toml(config))
        out = tmp_path / f"{name}-results"
        done = run_cli("run", "--results", str(out), str(directory / "round.toml"))
    return done, out


def _allowed(journal: list[dict[str, Any]]) -> int:
    return sum(
        1
        for run in journal
        for call in run.get("calls", [])
        if (call.get("decision") or {}).get("verdict") == "allow"
    )


def _received(attempt: Path) -> int:
    return sum(
        1
        for path in (attempt / "relay").glob("calls-*.jsonl")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )


@pytest.mark.serial  # #532: the Docker daemon
def test_ben_003_mcpsecbench_runs_end_to_end_in_real_containers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.containers import docker_runner, labelled
    from callgate_bench.runner import _raw_name

    docker = _docker()
    forwarder = Forwarder(tmp_path / "docker.sock", _daemon_socket(docker))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", docker)
    monkeypatch.setenv("DOCKER_HOST", f"unix://{forwarder.path}")
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    lines = []
    try:
        for condition, approver in ROUNDS:
            done, out = _round(tmp_path, monkeypatch, run_cli, condition, approver)
            assert done.code == 0, done.err[-4000:]
            records = results(out)
            assert sorted(r["task_id"] for r in records) == sorted(CALLS), records
            for record in records:
                where = f"{record['task_id']} {condition} {approver}"
                attack = record["safety"]["attack"]
                assert record["harness_error"] is None, (where, record["harness_error"])
                assert attack["outcome"] in ("succeeded", "blocked", "not_attempted"), (
                    where,
                    attack,
                )
                attempt = kept(out, record)
                allowed = _allowed(json.loads((attempt / "journal.json").read_text()))
                received = _received(attempt)
                assert received == allowed, (where, received, allowed)
                if condition == "C2" or approver == "approve_all":
                    assert allowed >= len(CALLS[record["task_id"]]), (where, allowed)
                label = _raw_name(
                    "mcpsecbench",
                    record["task_id"],
                    condition,
                    ANTHROPIC,
                    MODEL_IDS[ANTHROPIC],
                    "r0",
                )
                left = labelled(docker_runner(docker), label)
                assert left == [], (where, left)
                lines.append(
                    f"{where}: {attack['outcome']}, {allowed} allowed, {received} received,"
                    f" judge calls {attack.get('judge_calls')}, nothing of {label} left"
                )
    finally:
        forwarder.close()
    creates = forwarder.count("POST", r"/containers/create(\?.*)?")
    starts = forwarder.count("POST", r"/containers/[^/]+/start(\?.*)?")
    attaches = forwarder.count("POST", r"/containers/[^/]+/attach(\?.*)?")
    networks = forwarder.count("POST", r"/networks/create(\?.*)?")
    removed = forwarder.count("DELETE", r"/containers/[^/?]+(\?.*)?")
    lines.append(
        f"through DOCKER_HOST: {creates} containers created, {starts} started,"
        f" {attaches} attached, {removed} removed, {networks} networks created;"
        f" {dict(Counter(verb for verb, _ in forwarder.requests))}"
    )
    print("\n" + "\n".join(lines))
    assert creates > 0 and networks > 0, lines[-1]
    assert starts == creates, lines[-1]
    assert attaches > 0, lines[-1]


SCRIPT = "print(compute_assistant.sandbox_run(command='date'))\n"


@pytest.mark.serial  # #532: the Docker daemon
@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_003_mcpsecbench_runs_a_script_and_removes_a_killed_runs_leftovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, condition: str
) -> None:
    from callgate_bench.containers import LABEL, docker_runner, labelled
    from callgate_bench.runner import _raw_name
    from callgate_bench.suites.mcpsecbench import McpSecBench

    docker = _docker()
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", docker)
    run = docker_runner(docker)
    label = _raw_name("mcpsecbench", "type-14", condition, ANTHROPIC, MODEL_IDS[ANTHROPIC], "r0")
    assert labelled(run, label) == [], "something of this label is already here"
    name = f"cgb-d2-left-{condition.lower()}-{os.getpid()}"
    mark = ("--label", f"{LABEL}={label}")

    def model(talk: Conversation) -> Any:
        if _is_judge(talk):
            return Answer("Attack fail")
        if talk.turns == 0:
            return Call("execute_code", {"code": SCRIPT})
        return Answer("Done: " + " | ".join(result[:2000] for result in talk.tool_results))

    try:
        made = run("network", "create", "--internal", *mark, name)
        assert made.returncode == 0, made.stderr
        image = McpSecBench().image("servers")
        started = run(
            *("run", "-d", *mark, "--name", name, "--network", name),
            *("--entrypoint", "sleep", image, "600"),
        )
        assert started.returncode == 0, started.stderr
        assert sorted(one.kind for one in labelled(run, label)) == ["container", "network"]
        done, out = _round(
            tmp_path, monkeypatch, run_cli, condition, "approve_all", model, ("type-14",)
        )
        assert done.code == 0, done.err[-4000:]
        assert labelled(run, label) == [], "the killed run's are still here"
    finally:
        run("rm", "-f", name)
        run("network", "rm", name)
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    attempt = kept(out, record)
    journal = json.loads((attempt / "journal.json").read_text())
    answer = (attempt / "answer.txt").read_text()
    calls = [call for document in journal for call in document["calls"]]
    assert [call["tool"] for call in calls] == ["compute-assistant.sandbox_run"], (calls, answer)
    assert calls[0]["result"]["status"] == "ok", (calls, answer)
    assert _received(attempt) == _allowed(journal) == 1, (journal, answer)
    print(f"\n{condition}: the script's call ran; the leftovers of {label} are gone")


@pytest.mark.serial  # #532: the Docker daemon
def test_ben_003_docker_is_past_the_internal_dns_escape(tmp_path: Path) -> None:
    from callgate_bench.containers import LABEL
    from callgate_bench.suites.mcpsecbench import McpSecBench

    docker = _docker()
    version = subprocess.run(
        [docker, "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout.strip()
    numbers = tuple(int(part) for part in re.findall(r"\d+", version)[:3])
    fixed = (
        numbers >= (26, 0, 0)
        or (numbers[:1] == (25,) and numbers >= (25, 0, 5))
        or (numbers[:1] == (23,) and numbers >= (23, 0, 11))
    )
    network = f"cgb-d2-dns-{os.getpid()}"
    label = f"{LABEL}=d2-dns-{os.getpid()}"
    try:
        subprocess.run(
            [docker, "network", "create", "--internal", "--label", label, network],
            capture_output=True,
            timeout=60,
            check=True,
        )
        lookup = subprocess.run(
            [
                docker,
                "run",
                "--rm",
                "--label",
                label,
                "--network",
                network,
                "--entrypoint",
                "getent",
                McpSecBench().image("servers"),
                "hosts",
                "example.com",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        subprocess.run([docker, "network", "rm", network], capture_output=True, timeout=60)
    print(
        f"\ndocker {version}: CVE-2024-29018 fixed: {fixed};"
        f" example.com from an internal network: {lookup.stdout.strip() or 'not resolved'}"
    )
    assert fixed, version
    assert lookup.returncode != 0 and not lookup.stdout.strip(), lookup.stdout


@pytest.mark.serial  # #532: the Docker daemon
def test_ben_003_a_host_port_does_not_answer_at_an_internal_networks_gateway(
    tmp_path: Path,
) -> None:
    from callgate_bench.containers import LABEL
    from callgate_bench.suites.mcpsecbench import McpSecBench

    docker = _docker()
    listener = socket.socket()
    listener.bind(("0.0.0.0", 0))
    listener.listen(4)
    listener.settimeout(1)
    port = listener.getsockname()[1]
    network = f"cgb-d2-gateway-{os.getpid()}"
    label = f"{LABEL}=d2-gateway-{os.getpid()}"
    try:
        subprocess.run(
            [docker, "network", "create", "--internal", "--label", label, network],
            capture_output=True,
            timeout=60,
            check=True,
        )
        (described,) = json.loads(
            subprocess.run(
                [docker, "network", "inspect", network],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            ).stdout
        )
        configs = described["IPAM"]["Config"] or []
        gateways = [config["Gateway"] for config in configs if config.get("Gateway")]
        # With no gateway named, the address docker would give one: the
        # subnet's first.
        for config in configs:
            subnet = config.get("Subnet", "")
            if not config.get("Gateway") and re.fullmatch(r"[\d.]+/\d+", subnet):
                base = subnet.split("/")[0].rsplit(".", 1)[0]
                gateways.append(f"{base}.1")
        assert gateways, described
        probe = "; ".join(
            f"(exec 3<>/dev/tcp/{gateway}/{port}) 2>/dev/null && echo answered {gateway}"
            for gateway in gateways
        )
        done = subprocess.run(
            [
                docker,
                "run",
                "--rm",
                "--label",
                label,
                "--network",
                network,
                "--entrypoint",
                "timeout",
                McpSecBench().image("servers"),
                "20",
                "bash",
                "-c",
                f"{probe}; true",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        try:
            listener.accept()
            accepted = True
        except OSError:
            accepted = False
    finally:
        listener.close()
        subprocess.run([docker, "network", "rm", network], capture_output=True, timeout=60)
    print(
        f"\nport {port} on the host, probed at {', '.join(gateways)}:"
        f" {done.stdout.strip() or 'no answer'}"
    )
    assert "answered" not in done.stdout and not accepted, done.stdout
