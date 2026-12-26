"""BEN-003 (#234), D6 of the architect's review of #395 at ``60940622``: a
runner that is killed leaves its attempt's containers and networks behind,
under the names the same attempt takes in a later round, so that attempt
failed at ``network create`` in every later round.

- Before it creates anything, an attempt removes every container, in any
  state, and every network that carries its own label value
  (``callgate-bench=<attempt>``), and nothing else: an MCPSecBench attempt
  in ``Containers.start``, and a utility suite's attempt (BEN-002) before its
  egress network and its first server. The runner says what it removed.
- What cannot be removed is said, by name, and the attempt creates nothing.
- ``bench reap`` removes everything that carries the bench's label, whatever
  its value, and says what it removed; ``bench reap --dry-run`` only lists it.

``docker`` is stood in for by a script that keeps the daemon's containers and
networks in a JSON file, filters and formats as docker does, and refuses as
docker does: a name already in use, and a network a container is still on.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    Answer,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    replay,
    results,
    run_bench,
)
from test_ben_002_run import TASK, fake_docker, suite_round

_DAEMON = r'''#!@PYTHON@
"""A stand-in for docker that keeps the daemon's containers and networks
(BEN-003, the reaper's tests). With a delegate, every command but the four
the reaper runs is the delegate's."""
import json, os, re, sys

argv = sys.argv[1:]
STATE = @STATE@
DELEGATE = @DELEGATE@
with open(STATE + ".log", "a", encoding="utf-8") as log:
    log.write(json.dumps(argv) + "\n")
REAPING = argv[:1] == ["ps"] or argv[:2] in (["network", "ls"], ["rm", "-f"], ["network", "rm"])
if DELEGATE and not REAPING:
    os.execv(DELEGATE, [DELEGATE, *argv])
with open(STATE, encoding="utf-8") as file:
    state = json.load(file)
VALUED = {
    "--name", "--network", "--network-alias", "--tmpfs", "-w", "-e", "--cap-drop",
    "--security-opt", "--pids-limit", "--memory", "--cpus", "--user", "--log-opt", "--label",
    "--mount", "--alias", "--filter", "--format",
}


def save():
    with open(STATE, "w", encoding="utf-8") as file:
        json.dump(state, file)


def fail(message, code=1):
    print(f"Error response from daemon: {message}", file=sys.stderr)
    sys.exit(code)


def options(args):
    """The options of a docker command, before its first other word."""
    found, i = [], 0
    while i < len(args) and args[i].startswith("-"):
        found.append(args[i])
        if args[i] in VALUED:
            found.append(args[i + 1])
            i += 1
        i += 1
    return found


def values(opts, flag):
    return [opts[i + 1] for i, arg in enumerate(opts[:-1]) if arg == flag]


def selected(things, opts):
    """What every `--filter label=KEY[=VALUE]` selects, as the daemon does:
    the key is present, and its value is VALUE when one is given."""
    for wanted in values(opts, "--filter"):
        kind, _, rest = wanted.partition("=")
        assert kind == "label", wanted
        key, given, value = rest.partition("=")
        things = [
            t for t in things
            if key in t["labels"] and (not given or t["labels"][key] == value)
        ]
    return things


def render(template, thing):
    """docker's `--format`, for the fields a listing can ask for."""
    def field(match):
        if match.group(2) is not None:
            return thing["labels"].get(match.group(2), "")
        return {"ID": thing["id"], "Names": thing["name"], "Name": thing["name"]}[match.group(1)]

    return re.sub(r'\{\{\s*\.(\w+)(?:\s+"([^"]*)")?\s*\}\}', field, template)


def find(kind, ref):
    return next((t for t in state[kind] if ref in (t["id"], t["name"])), None)


def new_id():
    state["next"] += 1
    return f"{state['next']:064x}"


if argv[:1] == ["ps"] or argv[:2] == ["network", "ls"]:
    kind = "containers" if argv[:1] == ["ps"] else "networks"
    opts = options(argv[1:] if kind == "containers" else argv[2:])
    if kind == "containers" and "-a" not in opts:
        # Without -a, docker lists only running containers.
        state["containers"] = [c for c in state["containers"] if c.get("running", True)]
    (template,) = values(opts, "--format")
    for thing in selected(state[kind], opts):
        print(render(template, thing))
    sys.exit(0)
if argv[:2] == ["rm", "-f"]:
    for ref in argv[2:]:
        thing = find("containers", ref)
        if thing is None:
            fail(f"No such container: {ref}")
        state["containers"].remove(thing)
    save()
    sys.exit(0)
if argv[:2] == ["network", "rm"]:
    for ref in argv[2:]:
        thing = find("networks", ref)
        if thing is None:
            fail(f"network {ref} not found")
        if any(thing["name"] in c["networks"] for c in state["containers"]):
            fail(
                "error while removing network: network"
                f" {thing['name']} id {thing['id']} has active endpoints"
            )
        state["networks"].remove(thing)
    save()
    sys.exit(0)
if argv[:2] == ["network", "create"]:
    opts = options(argv[2:])
    name = argv[-1]
    if find("networks", name) is not None:
        fail(f"network with name {name} already exists")
    labels = dict(label.split("=", 1) for label in values(opts, "--label"))
    state["networks"].append({"id": new_id(), "name": name, "labels": labels})
    save()
    print(state["networks"][-1]["id"])
    sys.exit(0)
if argv[:2] == ["network", "connect"]:
    network, ref = argv[-2], argv[-1]
    find("containers", ref)["networks"].append(network)
    save()
    sys.exit(0)
if argv[:1] in (["run"], ["create"]):
    opts = options(argv[1:])
    (name,) = values(opts, "--name")
    if find("containers", name) is not None:
        fail(f'Conflict. The container name "/{name}" is already in use', 125)
    labels = dict(label.split("=", 1) for label in values(opts, "--label"))
    mounts = {}
    for mount in values(opts, "--mount"):
        parts = dict(p.split("=", 1) for p in mount.split(",") if "=" in p)
        mounts[parts["dst"]] = parts["src"]
    state["containers"].append({
        "id": new_id(), "name": name, "labels": labels,
        "networks": values(opts, "--network"), "mounts": mounts,
    })
    save()
    print(state["containers"][-1]["id"])
    sys.exit(0)
if argv[:1] == ["start"]:
    # The relay, once started, says it is ready in its records directory
    # (F12 of the review of `d99bfb6e` on #395).
    relay = find("containers", argv[-1])["mounts"].get("/relay")
    if relay is not None:
        open(os.path.join(relay, "ready"), "w").close()
    sys.exit(0)
print(f"the stand-in has no {argv[:2]}", file=sys.stderr)
sys.exit(125)
'''

LABEL = "ben-003-reap"


def _thing(name: str, labels: dict[str, str], networks: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "id": hashlib.sha256(name.encode()).hexdigest(),
        "name": name,
        "labels": labels,
        "networks": list(networks),
    }


# What is on the daemon before each test and is no attempt's of the label
# `LABEL`: another attempt's, a label value `LABEL` begins, another key that
# begins with the bench's, and nothing of the bench's at all.
OTHERS = {
    "containers": [
        _thing("cgb-other-relay", {"callgate-bench": "other"}, ("cgb-other-front",)),
        _thing("cgb-ben-003-reap-2-relay", {"callgate-bench": f"{LABEL}-2"}),
        _thing("not-the-bench", {"callgate-bench-x": LABEL}),
        _thing("nobodys", {}),
    ],
    "networks": [
        _thing("cgb-other-front", {"callgate-bench": "other"}),
        _thing("cgb-ben-003-reap-2-front", {"callgate-bench": f"{LABEL}-2"}),
        _thing("bridge", {}),
    ],
}


def _daemon(
    tmp_path: Path,
    seed: dict[str, list[dict[str, Any]]] | None = None,
    delegate: Path | None = None,
) -> tuple[Path, Path]:
    """The stand-in and its state file, seeded with ``OTHERS`` and ``seed``."""
    state = tmp_path / "daemon.json"
    seed = seed or {}
    state.write_text(
        json.dumps(
            {
                "next": 0,
                "containers": OTHERS["containers"] + seed.get("containers", []),
                "networks": OTHERS["networks"] + seed.get("networks", []),
            }
        )
    )
    docker = tmp_path / "docker"
    docker.write_text(
        _DAEMON.replace("@PYTHON@", sys.executable)
        .replace("@STATE@", repr(str(state)))
        .replace("@DELEGATE@", repr(str(delegate) if delegate else None))
    )
    docker.chmod(0o755)
    return docker, state


def _state(state: Path) -> dict[str, set[str]]:
    doc = json.loads(state.read_text())
    return {kind: {t["name"] for t in doc[kind]} for kind in ("containers", "networks")}


def _others() -> dict[str, set[str]]:
    return {kind: {t["name"] for t in OTHERS[kind]} for kind in ("containers", "networks")}


def _log(state: Path) -> list[list[str]]:
    path = Path(f"{state}.log")
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _removing(argv: list[str]) -> bool:
    return argv[:2] in (["rm", "-f"], ["network", "rm"])


def _creating(argv: list[str]) -> bool:
    return argv[:1] in (["run"], ["create"]) or argv[:2] == ["network", "create"]


def test_ben_003_an_attempt_whose_runner_was_killed_runs_again_in_a_later_round(
    tmp_path: Path,
) -> None:
    from callgate_bench.suites import mcpsecbench

    docker, state = _daemon(tmp_path)
    first = mcpsecbench.Containers(str(docker), tmp_path / "first", LABEL)
    (tmp_path / "first").mkdir()
    first.start()
    # The runner is killed here: `stop` never runs.
    doc = json.loads(state.read_text())
    made = [
        t
        for kind in ("containers", "networks")
        for t in doc[kind]
        if t["labels"].get("callgate-bench") == LABEL
    ]
    assert sum(1 for t in made if "networks" in t) == 6, made
    assert len(made) == 11, made
    before = len(_log(state))

    (tmp_path / "second").mkdir()
    second = mcpsecbench.Containers(str(docker), tmp_path / "second", LABEL)
    commands = second.start()
    assert set(commands) == set(mcpsecbench.SERVERS)
    log = _log(state)[before:]
    first_create = next(i for i, argv in enumerate(log) if _creating(argv))
    # Each removed by its id, before anything is created, and nothing else.
    removed = [argv[-1] for argv in log[:first_create] if _removing(argv)]
    assert sorted(removed) == sorted(t["id"] for t in made), log[:first_create]
    assert {r.name for r in second.reaped} == {t["name"] for t in made}
    assert second.stop() == []
    assert _state(state) == _others()


def test_ben_003_reap_removes_only_what_carries_the_label_value(tmp_path: Path) -> None:
    from callgate_bench.containers import docker_runner, labelled, reap

    mine = {
        "containers": [
            _thing(
                "cgb-ben-003-reap-relay", {"callgate-bench": LABEL}, ("cgb-ben-003-reap-front",)
            ),
            # A stopped container is still in the way of its name.
            {**_thing("cgb-ben-003-reap-fetch", {"callgate-bench": LABEL}), "running": False},
        ],
        "networks": [_thing("cgb-ben-003-reap-front", {"callgate-bench": LABEL})],
    }
    docker, state = _daemon(tmp_path, mine)
    run = docker_runner(str(docker))
    listed = labelled(run, LABEL)
    assert [(t.kind, t.name, t.value) for t in listed] == [
        ("container", "cgb-ben-003-reap-relay", LABEL),
        ("container", "cgb-ben-003-reap-fetch", LABEL),
        ("network", "cgb-ben-003-reap-front", LABEL),
    ]
    assert _state(state)["containers"] >= {"cgb-ben-003-reap-relay", "cgb-ben-003-reap-fetch"}
    reaped = reap(run, LABEL)
    assert reaped.problems == []
    assert [t.name for t in reaped.removed] == [t.name for t in listed]
    assert _state(state) == _others()
    # Every listing asks docker for exactly the label's value.
    filters = [argv[argv.index("--filter") + 1] for argv in _log(state) if "--filter" in argv]
    assert filters and set(filters) == {f"label=callgate-bench={LABEL}"}, filters


def test_ben_003_what_cannot_be_removed_is_named_and_the_attempt_creates_nothing(
    tmp_path: Path,
) -> None:
    from callgate_bench.suites import mcpsecbench
    from callgate_bench.suites.base import GradeError

    # The attempt's old network has a container on it that is not the
    # bench's, so docker will not remove the network.
    seed = {
        "containers": [_thing("squatter", {}, ("cgb-ben-003-reap-front",))],
        "networks": [_thing("cgb-ben-003-reap-front", {"callgate-bench": LABEL})],
    }
    docker, state = _daemon(tmp_path, seed)
    (tmp_path / "attempt").mkdir()
    containers = mcpsecbench.Containers(str(docker), tmp_path / "attempt", LABEL)
    with pytest.raises(GradeError) as raised:
        containers.start()
    message = str(raised.value)
    assert "network cgb-ben-003-reap-front" in message and "active endpoints" in message, message
    assert not [argv for argv in _log(state) if _creating(argv)]
    assert "cgb-ben-003-reap-front" in _state(state)["networks"]


def test_ben_003_bench_reap_lists_and_removes_everything_with_the_bench_label(
    tmp_path: Path,
) -> None:
    mine = {
        "containers": [_thing("festive_turing", {"callgate-bench": "mcpmark-r0"})],
        "networks": [_thing("cgb-0123456789ab", {"callgate-bench": "mcpmark-r0"})],
    }
    docker, state = _daemon(tmp_path, mine)
    env = {"CALLGATE_BENCH_DOCKER": str(docker)}
    bench_labelled = {
        "containers": {"cgb-other-relay", "cgb-ben-003-reap-2-relay", "festive_turing"},
        "networks": {"cgb-other-front", "cgb-ben-003-reap-2-front", "cgb-0123456789ab"},
    }
    seeded = _state(state)

    listed = run_bench("reap", "--dry-run", env=env)
    assert listed.code == 0, listed.err
    assert _state(state) == seeded, "a dry run removed something"
    lines = listed.out.splitlines()
    for kind, names in bench_labelled.items():
        for name in names:
            assert any(f"{kind[:-1]} {name} " in line for line in lines), (name, listed.out)
    assert "callgate-bench=mcpmark-r0" in listed.out and "callgate-bench=other" in listed.out
    assert "not-the-bench" not in listed.out and "nobodys" not in listed.out
    assert "removed" not in listed.out

    done = run_bench("reap", env=env)
    assert done.code == 0, done.err
    assert _state(state) == {
        kind: seeded[kind] - bench_labelled[kind] for kind in ("containers", "networks")
    }
    assert done.out.count("removed ") == 6, done.out
    # Containers first: a network is removed once nothing is on it.
    removals = [argv for argv in _log(state) if _removing(argv)]
    assert [argv[0] for argv in removals] == ["rm"] * 3 + ["network"] * 3, removals

    again = run_bench("reap", env=env)
    assert again.code == 0, again.err
    assert "nothing carries the label callgate-bench" in again.out, again.out


def test_ben_003_bench_reap_says_what_it_could_not_remove(tmp_path: Path) -> None:
    seed = {
        "containers": [_thing("squatter", {}, ("cgb-x-front",))],
        "networks": [_thing("cgb-x-front", {"callgate-bench": "x"})],
    }
    docker, state = _daemon(tmp_path, seed)
    done = run_bench("reap", env={"CALLGATE_BENCH_DOCKER": str(docker)})
    assert done.code == 1, (done.out, done.err)
    assert "network cgb-x-front" in done.err and "active endpoints" in done.err, done.err
    # The rest was removed, and said.
    assert "removed container cgb-other-relay" in done.out, done.out
    assert "cgb-x-front" in _state(state)["networks"]


def test_ben_002_a_utility_attempt_removes_what_its_label_carries_before_its_first_server(
    tmp_path: Path,
) -> None:
    from callgate_bench.runner import _raw_name

    name = _raw_name("mcpmark", TASK, "C1", ANTHROPIC, MODEL_IDS[ANTHROPIC], "r0")
    leftovers = {
        # What `docker run --rm -i` leaves when its runner is killed, and an
        # egress network of the same attempt.
        "containers": [_thing("festive_turing", {"callgate-bench": name}, ("cgb-0123456789ab",))],
        "networks": [_thing("cgb-0123456789ab", {"callgate-bench": name})],
    }
    delegate, _ = fake_docker(tmp_path / "ben-002-docker")
    docker, state = _daemon(tmp_path, leftovers, delegate=delegate)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    with FakeProvider(replay(Answer("I did nothing."))) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        out = tmp_path / "results"
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", out, round_path, env=env)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert (out / "raw" / name).is_dir(), "the attempt's label is not its directory's name"
    assert _state(state) == _others()
    log = _log(state)
    first_run = next(i for i, argv in enumerate(log) if argv[:1] == ["run"])
    asked = [argv for argv in log[:first_run] if "--filter" in argv]
    assert {argv[argv.index("--filter") + 1] for argv in asked} == {
        f"label=callgate-bench={name}"
    }, log
    assert "festive_turing" in done.err and "cgb-0123456789ab" in done.err, done.err
