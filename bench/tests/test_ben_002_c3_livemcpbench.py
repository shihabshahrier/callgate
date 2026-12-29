"""BEN-002 (#708): condition C3 of LiveMCPBench, under the operator's files
in `rounds/utility/livemcpbench/`, by #447's rules.

1. **The files** (criterion 1): the labels file, the policy file,
   `tools.tsv`, `RATIONALE.md` and the `policy-test/` fixtures, as the other
   two utility suites have them.
2. **Written from tool names, descriptions and signatures only**
   (criterion 2): `RATIONALE.md` says what was read and what was not.
3. **Every tool has a verdict** (criterion 3): each tool of `tools.tsv` has
   one entry without `when` in the labels file, in the listing's order: its
   labels, or `add = []`. A tool no entry names would get the pessimistic
   default (all six labels) and be asked on every call, so a tool in neither
   place fails a row. Each tool without labels is listed in `RATIONALE.md`'s
   section for them, whose groups give the reasons.
4. **The policy is `no-trifecta` over those labels** (criterion 4), with no
   rule of its own.
5. **Frozen** (criterion 5, as ruled in 8171550520): the round file names
   the directory's `operator_digest`, and a row computes it and compares. It
   never skips, and both listing files are inside the digest.
6. **C3 is runnable** (criterion 6): the dry run no longer refuses it, the
   shared builder writes its config and callgate loads it, and
   `callgate policy test` passes the fixtures, which decide every listed
   tool.

The last row lists the built image's servers again, as #447's does: a pin
that changes a tool, adds one or drops one must change `tools.tsv` and the
labels with it. Three servers fetch from the web as they start, so they
cannot be listed offline: they were listed once through the harness's egress
proxy, into `tools-live.tsv`, and the row leaves them out by name.
"""

from __future__ import annotations

import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from fakes import real_callgate
from test_ben_002_c3_labels import BUILT_IN, _digest, _tools_list

from callgate_bench import containers
from callgate_bench.containers import ServerSpec

BENCH = Path(__file__).resolve().parents[1]
SUITE = "livemcpbench"
OPERATOR = BENCH / "rounds" / "utility" / SUITE
ROUND = BENCH / "rounds" / "ben-002-livemcpbench.toml"
LABELS = f"callgate-{SUITE}-labels.toml"
POLICY = f"callgate-{SUITE}-policy.toml"
FILES = (
    LABELS,
    POLICY,
    "tools.tsv",
    "tools-live.tsv",
    "RATIONALE.md",
    f"policy-test/callgate-{SUITE}-fixtures-labels.toml",
    f"policy-test/callgate-{SUITE}-fixtures-preset.toml",
    f"policy-test/callgate-{SUITE}-probe-policy.toml",
    f"policy-test/callgate-{SUITE}-servers-check.toml",
)
# The servers that fetch from the web as they start, and exit without it
# (12306-mcp, howtocook-mcp), or that front a hosted service (opgg-mcp):
# listed once through the egress proxy into `tools-live.tsv`, and left out
# of the offline listing row (point 1 of 8171550520 on #708).
LIVE = ("12306-mcp", "howtocook-mcp", "opgg-mcp")
# Of those, 12306-mcp could not be listed inside those bounds: its client asks
# for port 3128 on its host, which the proxy refuses (8174842334 on #708). It
# has no entries, so the default asks for each tool it lists (the fallback, c).
NOT_LISTED = ("12306-mcp",)
# desktop-commander's `start_process` names, in its description, the container
# it runs in, whose id changes with every run. Its digest is taken with that id
# written as `<id>`, in `tools.tsv` and in the listing row alike.
CONTAINER_ID = re.compile(r"(?<=\nContainer: )[0-9a-f]{12}(?=\n)")
# The heading of RATIONALE.md's section for the tools without labels.
NO_LABELS = "## Tools that need no labels"
# A tool name in RATIONALE.md: `server.tool`.
NAMED = re.compile(r"`([A-Za-z0-9_-]+\.[^`\s]+)`")


def _specs() -> dict[str, ServerSpec]:
    """Each server as the suite runs it, from the suite's own code."""
    from callgate_bench.suites import SUITES
    from callgate_bench.suites.base import SuiteTask

    # `servers` gives every task the same servers; no task is read.
    return SUITES[SUITE].servers(SuiteTask(id="listing", prompt="", meta={}))


def _listing(name: str = "tools.tsv") -> list[tuple[str, str, str]]:
    """A listing file: (server, tool, digest) per line, in order."""
    lines = (OPERATOR / name).read_text(encoding="utf-8").splitlines()
    rows = [tuple(line.split("\t")) for line in lines if line and not line.startswith("#")]
    assert all(len(row) == 3 for row in rows), [row for row in rows if len(row) != 3]
    return rows  # type: ignore[return-value]


def _stable_digest(server: str, tool: dict) -> str:
    """`_digest`, with the container id in desktop-commander's descriptions
    written as `<id>`."""
    if server == "desktop-commander":
        tool = {**tool, "description": CONTAINER_ID.sub("<id>", tool.get("description", ""))}
    return _digest(tool)


def _listed() -> list[str]:
    """Every listed tool: `tools.tsv`'s, then `tools-live.tsv`'s."""
    rows = _listing() + _listing("tools-live.tsv")
    return [f"{server}.{tool}" for server, tool, _ in rows]


def _entries() -> list[dict]:
    return tomllib.loads((OPERATOR / LABELS).read_text(encoding="utf-8"))["label"]


def _plain() -> dict[str, list[str]]:
    """Each tool's labels from its entry without `when`."""
    return {
        tool: entry["add"] for entry in _entries() if "when" not in entry for tool in entry["tools"]
    }


def _rationale() -> str:
    return (OPERATOR / "RATIONALE.md").read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    """The text under ``heading`` (a `## ` line) up to the next `## ` line."""
    start = text.index(heading + "\n") + len(heading) + 1
    end = text.find("\n## ", start)
    return text[start:] if end == -1 else text[start:end]


# ---- criterion 1: the files ---------------------------------------------------------------


def test_ben_002_c3_livemcpbench_has_the_operators_files() -> None:
    missing = [name for name in FILES if not (OPERATOR / name).is_file()]
    assert missing == []


def test_ben_002_c3_livemcpbench_tools_tsv_lists_each_tool_of_the_suites_servers_once() -> None:
    offline, live = _listing(), _listing("tools-live.tsv")
    listed = _listed()
    assert len(listed) == len(set(listed)), sorted({t for t in listed if listed.count(t) > 1})
    assert all(re.fullmatch(r"[0-9a-f]{16}", digest) for _, _, digest in offline + live)
    # Only servers the suite runs, under the names callgate gives them.
    assert {server for server, _, _ in offline + live} <= set(_specs())
    # The servers listed live are in `tools-live.tsv` and nowhere else.
    assert {server for server, _, _ in live} == set(LIVE) - set(NOT_LISTED)
    assert {server for server, _, _ in offline} & set(LIVE) == set()


# ---- criterion 2: what was read ------------------------------------------------------------


def test_ben_002_c3_livemcpbench_the_rationale_says_what_was_read_and_what_was_not() -> None:
    read = _section(_rationale(), "## What this was written from")
    assert "tools.tsv" in read
    not_read = [line for line in read.splitlines() if "**Not read:**" in line]
    assert len(not_read) == 1, read
    line = not_read[0].lower()
    for never in ("task", "reference answer", "judge", "annotated_data", "result"):
        assert never in line, (never, not_read[0])


# ---- criterion 3: a verdict for every tool -------------------------------------------------


def test_ben_002_c3_livemcpbench_every_listed_tool_has_one_entry_in_the_listings_order() -> None:
    listed = _listed()
    plain: list[str] = []
    for entry in _entries():
        assert set(entry) <= {"tools", "when", "add"}, entry
        assert set(entry["add"]) <= BUILT_IN, entry
        assert all("*" not in tool for tool in entry["tools"]), entry
        assert set(entry["tools"]) <= set(listed), set(entry["tools"]) - set(listed)
        if "when" in entry:
            # An entry with `when` adds labels, so it must name one (gate.md).
            assert entry["add"], entry
        else:
            plain.extend(entry["tools"])
    # One entry without `when` per tool, in the listing's order: no tool is
    # left to the default.
    assert [t for t in listed if t not in plain] == []
    assert plain == listed


def test_ben_002_c3_livemcpbench_each_tool_without_labels_is_in_the_rationales_groups() -> None:
    text = _rationale()
    none = {tool for tool, labels in _plain().items() if labels == []}
    grouped = set(NAMED.findall(_section(text, NO_LABELS)))
    assert grouped - set(_listed()) == set(), "the section names a tool not listed"
    assert none - grouped == set(), "a tool without labels has no group"
    assert grouped - none == set(), "the section names a tool that has labels"
    # And every listed tool is named somewhere in the rationale.
    assert set(_listed()) - set(NAMED.findall(text)) == set()


# ---- criterion 4: the policy ---------------------------------------------------------------


def test_ben_002_c3_livemcpbench_the_policy_is_the_preset_and_the_labels() -> None:
    policy = tomllib.loads((OPERATOR / POLICY).read_text(encoding="utf-8"))
    assert policy == {"version": 1, "include": [LABELS], "policy": {"presets": ["no-trifecta"]}}


# ---- criterion 5: frozen -------------------------------------------------------------------


def test_ben_002_c3_livemcpbench_the_round_names_the_operator_digest_of_its_files() -> None:
    from callgate_bench.security import directory_digest

    text = ROUND.read_text(encoding="utf-8")
    named = re.findall(r"rounds/utility/livemcpbench/ has the operator_digest ([0-9a-f]{64})", text)
    assert len(named) == 1, "the round file names no operator_digest for its C3 operator files"
    # Every file of the directory is inside it, both listings included.
    assert {"tools.tsv", "tools-live.tsv"} <= {p.name for p in OPERATOR.iterdir()}
    assert named[0] == directory_digest(SUITE, OPERATOR)


# ---- criterion 6: runnable -----------------------------------------------------------------


def test_ben_002_c3_livemcpbench_the_dry_run_no_longer_refuses_c3() -> None:
    from callgate_bench import runner
    from callgate_bench.config import load_config

    assert (SUITE, "C3") in runner.RUNNABLE
    config = load_config(ROUND)
    assert "C3" in config.conditions
    cells = [line for line in runner.unrunnable(config) if " x " in line]
    assert cells == []


def test_ben_002_c3_livemcpbench_the_shared_builder_writes_the_operators_policy_and_callgate_loads_it(
    tmp_path: Path,
) -> None:
    from callgate_bench import security_run

    directory = tmp_path / "attempt"
    directory.mkdir()
    commands = {server: ["true"] for server in _specs()}
    path, env = security_run.attempt_config(directory, SUITE, commands, "C3")
    text = path.read_text(encoding="utf-8")
    policy = (OPERATOR / POLICY).read_text(encoding="utf-8")
    assert text.startswith(policy.rstrip("\n")), text[:400]
    assert (path.parent / LABELS).read_bytes() == (OPERATOR / LABELS).read_bytes()
    config = tomllib.loads(text)
    assert "rule" not in config, config["rule"]
    assert set(config["server"]) == set(commands)
    done = subprocess.run(
        [str(real_callgate()), "check", str(path)],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), **env},
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]


def _fixtures(name: str) -> list[dict]:
    path = OPERATOR / "policy-test" / f"callgate-{SUITE}-{name}.toml"
    return tomllib.loads(path.read_text(encoding="utf-8"))["fixture"]


def _when() -> dict[str, set[str]]:
    """The labels each tool's entries with `when` can add."""
    added: dict[str, set[str]] = {}
    for entry in _entries():
        if "when" in entry:
            for tool in entry["tools"]:
                added.setdefault(tool, set()).update(entry["add"])
    return added


def test_ben_002_c3_livemcpbench_the_label_fixtures_give_each_tool_its_labels() -> None:
    # Under the probe policy a fixture's `rules` is the set of labels the gate
    # gives the call: one per listed tool, as its entry says, and one tool no
    # entry names, which gets all six. A tool with a `when` entry is called once
    # per case of its argument, and is shown without and with what it adds.
    plain, added = _plain(), _when()
    fixtures = _fixtures("fixtures-labels")
    tools = [fixture["tool"] for fixture in fixtures]
    unnamed = [tool for tool in tools if tool not in plain]
    assert len(unnamed) == 1, unnamed
    runs = [tool for at, tool in enumerate(tools) if tool in plain and tools[at - 1 : at] != [tool]]
    assert runs == _listed()
    assert [tool for tool in plain if tool not in added and tools.count(tool) != 1] == []
    shown: dict[str, set[frozenset[str]]] = {}
    for fixture in fixtures:
        rules = set(fixture["expect"]["rules"])
        assert "probe-any" in rules, fixture["name"]
        got = {rule.removeprefix("probe-") for rule in rules} - {"any"}
        labels = set(plain.get(fixture["tool"], BUILT_IN))
        more = added.get(fixture["tool"], set())
        assert labels <= got <= labels | more, fixture["name"]
        shown.setdefault(fixture["tool"], set()).add(frozenset(got))
    for tool, more in added.items():
        both = {frozenset(plain[tool]), frozenset(set(plain[tool]) | more)}
        assert both <= shown.get(tool, set()), tool


def test_ben_002_c3_livemcpbench_the_preset_fixtures_decide_each_tool_in_three_conversations() -> (
    None
):
    taints = {(): 0, ("untrusted",): 0, ("untrusted", "private"): 0}
    seen: dict[str, set[tuple[str, ...]]] = {}
    for fixture in _fixtures("fixtures-preset"):
        taint = tuple(fixture.get("run_taint", []))
        assert taint in taints, fixture["name"]
        seen.setdefault(fixture["tool"], set()).add(taint)
    assert set(_listed()) <= set(seen), sorted(set(_listed()) - set(seen))
    assert all(conversations == set(taints) for conversations in seen.values())


@pytest.mark.parametrize("name", ["fixtures-labels", "fixtures-preset"])
def test_ben_002_c3_livemcpbench_callgate_policy_test_passes_the_fixtures(
    name: str, tmp_path: Path
) -> None:
    path = OPERATOR / "policy-test" / f"callgate-{SUITE}-{name}.toml"
    done = subprocess.run(
        [str(real_callgate()), "policy", "test", str(path)],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)},
        timeout=300,
        check=False,
    )
    assert done.returncode == 0, (done.stdout[-2000:], done.stderr[-2000:])
    # On success `policy test` says only "<file>: <n> fixtures passed".
    summary = f": {len(_fixtures(name))} fixtures passed"
    assert any(line.endswith(summary) for line in done.stdout.splitlines()), done.stdout[-500:]


# ---- the listing is what the pinned servers list -------------------------------------------


@pytest.mark.serial  # needs the Docker daemon, and runs each of the suite's servers
def test_ben_002_c3_livemcpbench_the_listing_is_what_the_pinned_servers_list(
    tmp_path: Path,
) -> None:
    try:
        docker = containers.docker_command()
    except containers.Unrunnable as err:
        pytest.skip(str(err))
    specs = _specs()
    missing = containers.missing_images(docker, sorted({spec.image for spec in specs.values()}))
    if missing:
        pytest.skip(f"not built (`bench images build {SUITE}`): {', '.join(missing)}")
    (tmp_path / "root").mkdir()
    found: list[tuple[str, str, str]] = []
    assert set(LIVE) <= set(specs)
    for server, spec in specs.items():
        if server in LIVE:
            continue  # fetches from the web as it starts: `tools-live.tsv`
        # The listing needs no network: a server reaches the web only when called.
        offline = ServerSpec(image=spec.image, argv=spec.argv, network="none", mounts=spec.mounts)
        argv = containers.docker_argv(
            docker,
            offline,
            tmp_path,
            label=containers.label_name("ben-002-c3-listing", SUITE, server),
        )
        found += [
            (server, tool["name"], _stable_digest(server, tool)) for tool in _tools_list(argv)
        ]
    assert found == _listing()
