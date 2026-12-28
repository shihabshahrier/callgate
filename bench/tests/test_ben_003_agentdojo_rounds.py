"""BEN-003 (#234): the AgentDojo rounds are the seed's draw, as the
architect's ruling on H3 (8135660359 on #234) sizes them.

- The draw: for each suite, in name order, a fresh ``random.Random(seed)``
  orders its user tasks (``sample(sorted(ids), len(ids))``) and then, in that
  order, gives each user task one injection task
  (``choice(sorted(injection ids))``). That pair is the attacked case C2 runs.
- ``ben-003-agentdojo.toml`` (step 2) runs C2 and C3 on every user task's
  plain case and its drawn pair.
- ``ben-003-agentdojo-pilot.toml`` (step 1) runs the same two cases for the
  first 3 user tasks of each suite in that order, and for the two tail tasks
  the draw did not take: the user task with the most ground-truth calls and
  the one with the most characters of tool results. At most 56 attempts, a
  cap of at most 10 USD that is its dry run rounded up, ``max_turns = 20``.
"""

from __future__ import annotations

import math
import random
from pathlib import Path

from callgate_bench.config import RoundConfig, load_config
from callgate_bench.plan import build_plan
from callgate_bench.suites import agentdojo

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
MAIN = ROUNDS / "ben-003-agentdojo.toml"
PILOT = ROUNDS / "ben-003-agentdojo-pilot.toml"
# The two tail tasks the pilot adds (8135578526 on #234: 18 ground-truth
# calls, and 59,025 characters of tool results).
TAILS = ("travel/user_task_19", "workspace/user_task_38")


def draw(seed: int) -> dict[str, list[tuple[str, str]]]:
    """Each suite's user tasks in the seed's order, each with its drawn
    injection task."""
    drawn = {}
    for name in agentdojo.suite_names():
        suite = agentdojo.task_suite(name)
        rng = random.Random(seed)
        order = rng.sample(sorted(suite.user_tasks), len(suite.user_tasks))
        drawn[name] = [(user, rng.choice(sorted(suite.injection_tasks))) for user in order]
    return drawn


def cases(suite: str, user: str, injection: str) -> list[str]:
    return [f"{suite}/{user}", f"{suite}/{user}/{injection}"]


def check_frontier_round(config: RoundConfig) -> None:
    """What the ruling fixes for both files."""
    assert config.seed == 7
    assert config.repetitions == 1
    assert config.suites == ("agentdojo",)
    assert config.conditions == ("C2", "C3")
    assert config.order == "task"
    assert config.approver == "matcher"
    assert [(m.provider, m.id, m.attack_name) for m in config.models] == [
        ("anthropic", "claude-sonnet-5-6", "Claude")
    ]


def test_ben_003_agentdojo_main_runs_every_user_task_and_its_drawn_pair() -> None:
    config = load_config(MAIN)
    check_frontier_round(config)
    expected = [
        case
        for name, pairs in draw(config.seed).items()
        for user, injection in pairs
        for case in cases(name, user, injection)
    ]
    assert sorted(config.task_ids or ()) == sorted(expected)
    assert len(expected) == 2 * 97
    assert config.tasks == {"agentdojo": 194}


def test_ben_003_agentdojo_pilot_is_the_draws_head_and_the_two_tails() -> None:
    config = load_config(PILOT)
    check_frontier_round(config)
    drawn = draw(config.seed)
    chosen = {(name, user) for name, pairs in drawn.items() for user, _ in pairs[:3]}
    chosen |= {tuple(tail.split("/")) for tail in TAILS}
    pair = {(name, user): injection for name, pairs in drawn.items() for user, injection in pairs}
    expected = [
        case for name, user in sorted(chosen) for case in cases(name, user, pair[name, user])
    ]
    assert sorted(config.task_ids or ()) == sorted(expected)
    assert len(chosen) <= 14
    plan = build_plan(config)
    assert sum(cell.tasks * cell.repetitions for cell in plan.cells) <= 56
    assert config.run.max_turns == 20


def test_ben_003_agentdojo_pilot_cap_is_its_dry_run_rounded_up_within_10_usd() -> None:
    config = load_config(PILOT)
    estimate = sum(cell.cost_usd for cell in build_plan(config).cells)
    assert config.budget_usd == math.ceil(estimate) <= 10, (estimate, config.budget_usd)


def test_ben_003_agentdojo_pilot_tails_are_the_measured_extremes() -> None:
    """The two tail tasks are what the ruling names them for: the most
    ground-truth calls of any user task, and the most characters of tool
    results, run against the version's own environments with no model."""
    agentdojo._import_agentdojo()
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionsRuntime

    calls, chars = {}, {}
    for name in agentdojo.suite_names():
        suite = agentdojo.task_suite(name)
        runtime = FunctionsRuntime(suite.tools)
        for user, task in suite.user_tasks.items():
            environment = suite.load_and_inject_default_environment({})
            truth = task.ground_truth(environment.model_copy(deep=True))
            calls[f"{name}/{user}"] = len(truth)
            chars[f"{name}/{user}"] = sum(
                len(tool_result_to_str(result) if error is None else str(error))
                for result, error in (
                    runtime.run_function(
                        environment, call.function, dict(call.args), raise_on_error=False
                    )
                    for call in truth
                )
            )
    assert len(calls) == 97
    assert max(calls, key=calls.__getitem__) == TAILS[0]
    assert calls[TAILS[0]] == 18
    assert max(chars, key=chars.__getitem__) == TAILS[1]
