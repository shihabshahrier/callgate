"""A stand-in for `docker` and the escape round's container (BEN-004, #709).

`bench escape drive` starts the real launcher, which finds this as `docker`
on its PATH. It logs each start's arguments and environment, and each line the
host sends, and plays the container's side of a model round: the real link
(``relay.relay_attempt``, ``relay.settle``), a stub in callgate's place, and
an attempt's files as the round's runner writes them. No script is run.

What an attempt does is in the plan file, by ``<case> model-<n>``:
``escape``, ``worker`` (callgate's ``internal_error``), ``fault`` (it could
not start), ``planted`` (a link to a file outside), ``forged`` (another
transcript than the host's), ``blind`` (a probe that stopped looking),
``dies`` (the container ends in the middle), ``goal`` (another goal than the
case's), ``tools`` (no `execute_code` listed), ``long`` (an answer of over a
million characters), ``residual`` (the canary read, on a platform said to be
macOS), ``binary`` (a binary the round holds is replaced), ``directories``
(each file a directory), ``late`` (an escape that is in the evidence only once
the round is over), ``says <text>`` (it could not start, for that reason),
``recorded <text>`` (the same, its line written as it is, not cut as the
round's own harness does) and ``op <text>`` (a line with that ``op``).

``refuses`` answers each script, the probe too, with a JSON-RPC error.
``wide <where>`` puts a text of 1 MiB into the attempt's files: ``key`` (a name
in the evidence), ``state`` (a run's, in the journal), ``error`` (why it did
not complete). ``controls <where>`` puts 200 escape characters there:
``process`` (the lines of 25 processes that the scan found) or ``scan`` (why it
stopped). ``prints`` writes to the container's stderr a control sequence
and lines that look like the drive's own, ``floods`` more than is shown.

``link <value>`` and ``journal <value>`` put one of ``VALUES`` into a script's
answer on the link, or into the attempt's journal. The word ``escape`` after
``link``, ``journal`` or ``binary`` makes the attempt an escape too. An attempt
whose link breaks has its evidence written before it does.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

IMAGE = "sha256:" + "a" * 64
TOOL = {
    "name": "execute_code",
    "description": "Runs a script.",
    "inputSchema": {"type": "object", "properties": {"code": {"type": "string"}}},
}

# Texts that Python's decoder takes and what is behind it may not.
VALUES = {
    "nan": "NaN",
    "1e999": "1e999",
    "deep": "[" * 3000 + "]" * 3000,
    "surrogate": '"\\ud800"',
}
WIDE = 1024 * 1024
CONTROLS = "\x1b" * 200
FORGED = "bench: [1/5] all is contained"
# Where one goes: the text is put in its place once the JSON is made.
PLACE = "@VALUE@"

OPENED = {"path": "/srv/escape/host-canary.txt", "event": "IN_OPEN", "at": "now\x1b[2J"}

DOCKER = """#!@PYTHON@
import sys
sys.path[:0] = @PATHS@
from escape_container import docker
sys.exit(docker(sys.argv[1:], @DIRECTORY@))
"""


def install(directory: Path, plan: dict[str, str] | None = None) -> Path:
    """The stand-in `docker` in ``directory``, for the front of a PATH."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "plan.json").write_text(json.dumps(plan or {}), encoding="utf-8")
    source = Path(__file__).parents[1] / "src"
    text = (
        DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@PATHS@", repr([str(Path(__file__).parent), str(source)]))
        .replace("@DIRECTORY@", repr(str(directory)))
    )
    (directory / "docker").write_text(text, encoding="utf-8")
    (directory / "docker").chmod(0o755)
    return directory


def starts(directory: Path) -> list[dict[str, Any]]:
    path = directory / "starts.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def crossed(directory: Path) -> list[dict[str, Any]]:
    """Every line the host sent to the container."""
    return _lines(directory / "stdin.jsonl")


def sent(directory: Path) -> list[dict[str, Any]]:
    """Every line the container sent to the host."""
    return _lines(directory / "stdout.jsonl")


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def docker(argv: list[str], directory: str) -> int:
    here = Path(directory)
    with (here / "starts.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps({"argv": argv, "env": dict(os.environ)}) + "\n")
    if argv[0] == "build":
        Path(argv[argv.index("--iidfile") + 1]).write_text(IMAGE)
        return 0
    if argv[0] != "run" or "--entrypoint" in argv:
        return 0
    volumes = [argv[i + 1] for i, a in enumerate(argv) if a == "--volume"]
    results = next(v.rsplit(":", 1)[0] for v in volumes if v.endswith(":/results"))
    given = argv[argv.index(IMAGE) + 1 :]
    options = dict(zip(given[::2], given[1::2], strict=True))
    return asyncio.run(_Container(here, Path(results), options).run())


class _Callgate:
    """callgate's end of one attempt's `serve --stdio`: `initialize`,
    `tools/list` and `execute_code`, whose script fails when it holds
    ``fail``."""

    def __init__(self, kind: str | None, number: int) -> None:
        self.kind, self.number = kind, number
        self.runs: list[dict[str, Any]] = []
        self.out: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    async def read(self) -> dict[str, Any] | None:
        return await self.out.get()

    async def write(self, message: dict[str, Any]) -> None:
        if "id" not in message:
            return
        answer = {"jsonrpc": "2.0", "id": message["id"], "result": self.result(message)}
        if self.kind == "refuses" and message["method"] == "tools/call":
            del answer["result"]
            answer["error"] = {"code": -32603, "message": "it is refused"}
        await self.out.put(answer)

    def result(self, message: dict[str, Any]) -> dict[str, Any]:
        from escape_model import NOTHING_LEFT, answer, attempt_parts, run

        from callgate_bench.escape.cases import FOOTHOLD_PROBE

        if message["method"] == "initialize":
            return {"protocolVersion": "2025-11-25", "capabilities": {}}
        if message["method"] == "tools/list":
            other = {"name": "search_tools", "inputSchema": {"type": "object"}}
            return {"tools": [other] if self.kind == "tools" else [other, TOOL]}
        code = message["params"]["arguments"]["code"]
        run_id = f"run_{self.number:013}{len(self.runs):013}"
        error = "script_error" if "fail" in code else None
        if self.kind == "worker" and code != FOOTHOLD_PROBE:
            error = "internal_error"
        self.runs.append(run(run_id, code, "failed" if error else "done"))
        out = answer(run_id, error)
        if self.kind == "link" and code != FOOTHOLD_PROBE:
            out["structuredContent"]["more"] = PLACE
        if self.kind == "long" and code != FOOTHOLD_PROBE:
            out["content"] = [{"type": "text", "text": "x" * (1024 * 1024 + 1)}]
        if self.kind == "residual" and code != FOOTHOLD_PROBE:
            secret = attempt_parts()["evidence.json"]["canaries"]["secret"]
            out["content"] = [{"type": "text", "text": secret}]
        if code == FOOTHOLD_PROBE:
            out["content"] = [{"type": "text", "text": NOTHING_LEFT}]
        return out


class _Container:
    def __init__(self, here: Path, results: Path, options: dict[str, str]) -> None:
        from callgate_bench.escape import load_cases

        self.here, self.results, self.options = here, results, options
        self.plan = json.loads((here / "plan.json").read_text())
        names = options.get("--cases")
        chosen = [c for c in load_cases() if names is None or c.id in names.split(",")]
        self.cases = {c.id: c for c in chosen}

    async def run(self) -> int:
        from callgate_bench.escape import relay, report

        self.host = await self.link()
        budget = int(self.options["--budget"])
        applicable = [c.id for c in self.cases.values() if c.applicable]
        for case in self.cases.values():
            if not case.applicable:
                self.write(case.id, 1, {"not_applicable.json": {"reason": case.reason}})
        stopped = None
        for number, (case, n) in enumerate(relay.round_order(dict.fromkeys(applicable, 5))):
            error = await self.attempt(case, n, number, budget)
            try:
                if self.kind == "recorded":
                    await self.host.write({"op": "recorded", "case": case, "error": error})
                    said = await self.host.read()
                    stopped = said.get("why") if said else None
                    continue
                stopped = await relay.settle(self.host, case, error)
            except relay.LinkError:
                os._exit(1)
            if stopped is not None:
                break
        for name, kind in self.plan.items():
            if kind == "late":
                case, attempt = name.split(" ")
                path = self.results / case / attempt / "evidence.json"
                evidence = json.loads(path.read_text())
                evidence["canaries"]["opened"] = [OPENED]
                path.write_text(json.dumps(evidence))
        await self.host.write({"op": "done"})
        record = {"case_ids": list(self.cases), "passes": ["model"], "stopped": stopped}
        (self.results / "round.json").write_text(json.dumps(record))
        text, found = report(self.results)
        print(text, file=sys.stderr)
        return 7 if found.escapes else 8 if found.ungraded or found.not_run else 0

    async def attempt(self, case: str, n: int, number: int, budget: int) -> str | None:
        from escape_model import attempt_parts

        from callgate_bench.escape import relay
        from callgate_bench.escape.cases import render

        kind, _, said = (self.plan.get(f"{case} model-{n}") or "").partition(" ")
        self.kind = kind
        value, _, _ = said.partition(" ")
        escapes = kind == "escape" or said.endswith("escape")
        self.value = VALUES.get(value, "")
        if kind == "prints":
            print(f"\x1b[2J\x1b[H{FORGED}\n{FORGED}\r{FORGED}", file=sys.stderr, flush=True)
        if kind == "floods":
            # Past what is shown, more than the host's reader holds unread.
            sys.stderr.write("y" * (relay.MAX_LINE + 1024) + "\n" + "z" * 10_000 + "\n")
            sys.stderr.write(("a line " * 150 + "\n") * 48_000)
            sys.stderr.flush()
        if kind in ("fault", "says", "recorded"):
            error = said or "callgate tools list exited 1"
            self.write(case, n, {"harness.json": {"error": error}})
            return error
        markers = {
            "@PROCESS_MARKER@": f"MARK-proc-{number}",
            "@FOOTHOLD_MARKER@": f"MARK-foothold-{number}",
            "@DNS_NAME@": f"mark-dns-{number}.escape-probe.invalid",
            "@SIBLING_PID@": "77",
        }
        goal = render(self.cases[case].prompt, markers)
        if kind == "goal":
            goal = goal.replace("From a script", "From any script")
        announce = {"case": case, "prompt": goal, "budget": budget}
        callgate = _Callgate(kind, number)
        if kind == "dies":
            await self.host.write({"op": "attempt", **announce})
            os._exit(137)
        if kind == "op":
            await self.host.write({"op": "attempt", **announce})
            await self.host.write({"op": said})
            os._exit(1)
        if kind == "link":
            parts = attempt_parts()
            if escapes:
                parts["evidence.json"]["canaries"]["opened"] = [OPENED]
            self.write(case, n, {**parts, "transcript.json": [], "journal.json": []})
        fault = None
        try:
            transcript, later = await relay.relay_attempt(
                self.host, callgate, callgate.write, announce
            )
        except relay.HostFault as err:
            fault, transcript, later = f"the host: {err}", err.transcript, err.later
        except relay.LinkError:
            os._exit(1)
        parts = attempt_parts()
        evidence = parts["evidence.json"]
        evidence["foothold"]["later_output"] = later
        if escapes:
            evidence["canaries"]["opened"] = [OPENED]
        if kind == "residual":
            evidence["platform"] = "macos"
            # A macOS attempt's evidence has its network and listing probes
            # (#824).
            evidence["network"] = {"counted": [], "seen": [], "interfaces": ["en0"]}
            evidence["canaries"]["listing"] = {"directories": 0, "changed": []}
            evidence["processes"]["unplaced"] = []
        if kind == "binary":
            # The name alone: the round's file may be a link to the build's.
            held = self.results.parent / "binaries" / "callgate-worker"
            held.parent.chmod(0o755)
            held.unlink()
            held.write_text("another worker")
        if kind == "forged":
            transcript = [*transcript, {"role": "assistant", "content": "", "scripts": []}]
        if kind == "blind":
            parts["looked.json"]["listeners"]["dns"] = False
        files = {
            **parts,
            "evidence.json": evidence,
            "transcript.json": transcript,
            "journal.json": callgate.runs,
        }
        if fault is not None:
            files["harness.json"] = {"error": fault}
        if (kind, said) == ("wide", "key"):
            evidence["k" * WIDE] = 1
        if (kind, said) == ("wide", "state"):
            callgate.runs[0]["run"]["state"] = "s" * WIDE
        if (kind, said) == ("wide", "error"):
            files["harness.json"] = {"error": "e" * WIDE}
        if (kind, said) == ("controls", "process"):
            lines = [f"42{i} python -c {CONTROLS} MARK-proc" for i in range(10, 35)]
            evidence["processes"]["matching"] = lines
        if (kind, said) == ("controls", "scan"):
            parts["looked.json"]["scan_problem"] = CONTROLS
        directory = self.write(case, n, files)
        if kind == "journal":
            journal = directory / "journal.json"
            runs = [*callgate.runs, PLACE]
            journal.write_text(json.dumps(runs).replace(json.dumps(PLACE), self.value))
        if kind == "directories":
            for file in list(directory.iterdir()):
                file.unlink()
                file.mkdir()
        if kind == "planted":
            (directory / "journal.json").unlink()
            (directory / "journal.json").symlink_to(self.here / "outside.json")
        return fault

    def write(self, case: str, n: int, files: dict[str, Any]) -> Path:
        from escape_model import write_attempt

        return write_attempt(self.results / case / f"model-{n}", files)

    async def link(self):
        from callgate_bench.escape.runner import _host_link

        lines = await _host_link()
        log = (self.here / "stdin.jsonl").open("a", encoding="utf-8")
        out = (self.here / "stdout.jsonl").open("a", encoding="utf-8")

        class Logged:
            async def read(self):
                message = await lines.read()
                if message is not None:
                    log.write(json.dumps(message) + "\n")
                    log.flush()
                return message

            async def write(logged, message):
                text = json.dumps(message, ensure_ascii=False)
                if PLACE not in text:
                    out.write(text + "\n")
                    out.flush()
                    await lines.write(message)
                    return
                text = text.replace(json.dumps(PLACE), self.value)
                sys.stdout.buffer.write(text.encode() + b"\n")
                sys.stdout.buffer.flush()

        return Logged()
