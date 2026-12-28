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
- Sized from the pilot (step 4 of 8142697003 on #12): AgentDojo's rows in
  ``estimates.toml`` are the second pilot run's means per request, the main
  round's ``max_turns`` is the most round trips any attempt of either pilot
  run needed plus 2 (not under 10), and its cap is its dry run's estimate
  rounded up to a whole USD.
"""

from __future__ import annotations

import math
import random
import tomllib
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
# The pilot's two runs (#12): the first at 3134ef82 (8142650348), the second
# at 2a1ec0d8 (8158579744), each 28 cases through C2 and C3. The second run's
# records, per condition: model requests (the sum of `round_trips`), then
# input tokens (cache reads and writes included), output tokens, cache writes
# and cache reads, summed over its 28 attempts. The records stay out of git,
# so the numbers are copied from them here.
SECOND_RUN = {
    "C2": (137, 830_210, 31_580, 237_928, 591_952),
    "C3": (148, 753_879, 33_373, 183_210, 570_317),
}
# The most round trips any attempt needed: 10 in the first run (C3), 11 in
# the second (C3).
MOST_ROUND_TRIPS = max(10, 11)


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


# The pilot's dry run when it was sized (8142135333 on #12), under the rows
# its own records later replaced.
PILOT_DRY_RUN_USD = 9.32


def test_ben_003_agentdojo_pilot_cap_is_its_dry_run_rounded_up_within_10_usd() -> None:
    """The cap is the dry run the pilot was sized by, rounded up, not over 10.
    Its records then replaced AgentDojo's rows, so the dry run now prices it
    from them, and that stays within the cap."""
    config = load_config(PILOT)
    assert config.budget_usd == math.ceil(PILOT_DRY_RUN_USD) <= 10
    estimate = sum(cell.cost_usd for cell in build_plan(config).cells)
    assert estimate <= config.budget_usd, (estimate, config.budget_usd)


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


def test_ben_003_agentdojo_rows_are_the_second_pilot_runs_means_per_request() -> None:
    """The dry run prices an AgentDojo attempt as `max_turns` requests (R3 of
    the review of #395), so the row is one request: each total of the second
    run's cell over its requests, to the nearest token."""
    table = tomllib.loads((ROUNDS / "estimates.toml").read_text())["agentdojo"]
    for condition, (requests, *totals) in SECOND_RUN.items():
        names = ("input_tokens", "output_tokens", "cache_write_tokens", "cache_read_tokens")
        expected = {
            name: round(total / requests) for name, total in zip(names, totals, strict=True)
        }
        assert table[condition] == expected, (condition, table[condition], expected)
    assert table["tasks"] == 1046


def test_ben_003_agentdojo_main_max_turns_is_the_pilots_most_round_trips_plus_2() -> None:
    config = load_config(MAIN)
    assert config.run.max_turns == max(MOST_ROUND_TRIPS + 2, 10) == 13


def test_ben_003_agentdojo_main_cap_is_its_dry_run_estimate() -> None:
    """Its estimate rounded up to a whole USD (8158652062 on #12), inside
    what the key's total has left after the two pilot runs (12.34 USD spent
    of 200, 8158569879)."""
    config = load_config(MAIN)
    estimate = sum(cell.cost_usd for cell in build_plan(config).cells)
    assert config.budget_usd == math.ceil(estimate), (estimate, config.budget_usd)
    assert 0 < estimate <= config.budget_usd <= 200 - 12.34
