"""BEN-002 (#447), P2 of the architect's read of PR #550: one writer for a
utility suite's C2 and C3 configs. The plan says C3 is "the same as C2
with" the policy and the approver; that holds by construction only when one
function writes both. `security_run.attempt_config` writes both for the
security suites, and now for the utility suites too: `runner`'s own writer
for a utility suite's C2 is gone, and a suite's C2 and C3 configs differ in
the policy, `[secrets]` and `[approvals]`, and in nothing else.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

SUITES = {"mcpmark": ("filesystem", "postgres"), "mcp-universe": ("yfinance", "calculator")}

# What C3 adds to C2: the operator's policy (its `include` of the labels and
# its `[policy]`), the keys' backend and the approval channel. What C2 has
# that C3 has not: its allow-all rule.
C3_ONLY = {"include", "policy", "secrets", "approvals"}
C2_ONLY = {"rule"}


def test_ben_002_c2_c3_the_runner_has_no_writer_of_its_own_for_a_utility_c2() -> None:
    from callgate_bench import runner

    assert not hasattr(runner, "suite_callgate_config"), (
        "a second writer of a utility suite's C2 config"
    )


@pytest.mark.parametrize("suite", sorted(SUITES))
def test_ben_002_c2_c3_a_suites_c2_and_c3_differ_only_in_policy_secrets_and_approvals(
    suite: str, tmp_path: Path
) -> None:
    from callgate_bench import security_run

    commands = {
        server: ["relay", server, "--record", f"calls-{server}.jsonl"] for server in SUITES[suite]
    }
    configs = {}
    for condition in ("C2", "C3"):
        directory = tmp_path / condition
        directory.mkdir()
        path, _ = security_run.attempt_config(directory, suite, commands, condition)
        text = path.read_text(encoding="utf-8").replace(str(directory), "<attempt>")
        configs[condition] = tomllib.loads(text)
    c2, c3 = configs["C2"], configs["C3"]
    assert set(c3) - set(c2) == C3_ONLY, sorted(c3)
    assert set(c2) - set(c3) == C2_ONLY, sorted(c2)
    for key in set(c2) & set(c3):
        assert c2[key] == c3[key], (key, c2[key], c3[key])
