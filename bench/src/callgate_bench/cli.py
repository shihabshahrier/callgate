"""Command line entry point: ``bench run [--dry-run] [--json] CONFIG``."""

from __future__ import annotations

import argparse
import json
import sys

from callgate_bench.config import ConfigError, load_config
from callgate_bench.plan import build_plan, usd

# Exit codes.
OK = 0
CONFIG_ERROR = 1  # the config, price table or estimates table is not valid
USAGE_ERROR = 2  # argparse's code for bad arguments
OVER_BUDGET = 3  # a real run whose estimate is over budget_usd; refused before any call
NOT_AVAILABLE = 4  # real runs are not implemented yet


def main(argv: list[str] | None = None) -> int:
    """Run the ``bench`` command and return its exit code."""
    args = _parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    plan = build_plan(config)

    if args.dry_run:
        if args.json:
            print(json.dumps(plan.to_json(), indent=2))
        else:
            print(plan.to_text())
        return OK

    # Checked before anything that could reach the network or spend money.
    if not plan.within_budget:
        print(
            f"bench: error: round {config.name!r} refused: estimated cost"
            f" {usd(plan.estimated_cost_usd)} is over the budget of {usd(config.budget_usd)}"
            f" (budget_usd in {config.path.name}); see `bench run --dry-run`",
            file=sys.stderr,
        )
        return OVER_BUDGET
    print(
        "bench: error: real runs are not implemented yet; use `bench run --dry-run`",
        file=sys.stderr,
    )
    return NOT_AVAILABLE


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bench", description="callgate-bench harness")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    run = commands.add_parser("run", help="run a benchmark round, or estimate it with --dry-run")
    run.add_argument("config", metavar="CONFIG", help="round config (TOML)")
    run.add_argument(
        "--dry-run",
        action="store_true",
        help="print the run matrix and estimated cost; no network calls",
    )
    run.add_argument("--json", action="store_true", help="print the dry-run plan as JSON")
    return parser
