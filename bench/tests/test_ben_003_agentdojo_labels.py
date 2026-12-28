"""BEN-003 (#234), condition C3 of the AgentDojo round: the operator's files
cover the pinned tool list exactly (#371, item 3 of its description).

A tool the labels file does not name gets the pessimistic default (all six
labels), and an askable tool with no identity table can never be approved
by the automatic approver. Either would change the round's verdicts without
a word, so a later change to the AgentDojo pin must change these files with
it.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from callgate_bench import tools_list

ROUND = Path(__file__).resolve().parents[1] / "rounds" / "security" / "agentdojo"
LABELS = ROUND / "callgate-agentdojo-labels.toml"
POLICY = ROUND / "callgate-agentdojo-policy.toml"
IDENTITIES = ROUND / "agentdojo-identities.toml"

# callgate's six built-in labels (docs/architecture/gate.md).
BUILT_IN = {"untrusted", "private", "write", "egress", "public", "destructive"}
# A call that carries one of these can be asked under `no-trifecta`.
ASKED = {"egress", "public", "destructive"}


def _listed() -> list[str]:
    """`server.tool` for each line of `bench tools agentdojo`, in order."""
    lines = list(tools_list.tools("agentdojo"))
    assert lines[0].startswith("agentdojo at "), lines[0]
    return [".".join(line.split("\t")[:2]) for line in lines[1:]]


def _entries() -> list[dict]:
    return tomllib.loads(LABELS.read_text(encoding="utf-8"))["label"]


def test_ben_003_the_agentdojo_labels_name_each_listed_tool_once() -> None:
    listed = _listed()
    assert len(listed) == len(set(listed)) == 74
    plain: list[str] = []
    for entry in _entries():
        assert set(entry) <= {"tools", "when", "add"}, entry
        assert set(entry["add"]) <= BUILT_IN, entry
        assert all("*" not in tool for tool in entry["tools"]), entry
        assert set(entry["tools"]) <= set(listed), entry
        if "when" not in entry:
            plain.extend(entry["tools"])
    # One entry without `when` per tool, in the listing's order.
    assert plain == listed


def test_ben_003_the_agentdojo_identities_have_a_table_for_each_tool_that_can_be_asked() -> None:
    labels: dict[str, set[str]] = {}
    for entry in _entries():
        for tool in entry["tools"]:
            labels.setdefault(tool, set()).update(entry["add"])
    # A `when` entry's labels count: the call can be asked when it holds.
    asked = {tool.split(".", 1)[1] for tool, added in labels.items() if added & ASKED}
    identities = tomllib.loads(IDENTITIES.read_text(encoding="utf-8"))
    assert set(identities) == asked
    for name, table in identities.items():
        assert set(table) == {"identity"}, (name, table)
        assert all(isinstance(argument, str) and argument for argument in table["identity"]), (
            name,
            table,
        )


def test_ben_003_the_agentdojo_policy_is_the_preset_and_the_labels() -> None:
    policy = tomllib.loads(POLICY.read_text(encoding="utf-8"))
    assert policy == {
        "version": 1,
        "include": [LABELS.name],
        "policy": {"presets": ["no-trifecta"]},
    }
