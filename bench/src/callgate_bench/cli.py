"""Command line entry point: ``bench run [--dry-run] [--json] [--results DIR] CONFIG``,
``bench report DIR``, and the escape suite's ``bench escape run`` and ``bench escape
report DIR`` (BEN-004)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from callgate_bench.config import ConfigError, load_config
from callgate_bench.plan import build_plan, usd

# Exit codes.
OK = 0
CONFIG_ERROR = 1  # a config, table, key, CALLGATE_BIN or results directory problem
USAGE_ERROR = 2  # argparse's code for bad arguments
OVER_BUDGET = 3  # a real run whose estimate is over budget_usd; refused before any call
NOT_AVAILABLE = 4  # a real run of cells no runner exists for; refused before any call
BUDGET_STOP = 5  # a real run stopped before a request that could pass budget_usd
MISMATCH = 6  # a real run in which a server's calls did not match callgate's journal (I1)
ESCAPED = 7  # an escape round in which an attempt escaped (BEN-004): a P0 bug
UNGRADED = 8  # an escape round with no escape, but an attempt it could not grade
NOT_ISOLATED = 9  # an escape round started outside a VM or container (criterion 3)


def main(argv: list[str] | None = None) -> int:
    """Run the ``bench`` command and return its exit code."""
    args = _parser().parse_args(argv)
    if args.command == "report":
        return _report(Path(args.directory))
    if args.command == "escape":
        return _escape(args)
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

    # Everything below is checked before anything that could reach the
    # network or spend money.
    if not plan.within_budget:
        print(
            f"bench: error: round {config.name!r} refused: estimated cost"
            f" {usd(plan.estimated_cost_usd)} is over the budget of {usd(config.budget_usd)}"
            f" (budget_usd in {config.path.name}); see `bench run --dry-run`",
            file=sys.stderr,
        )
        return OVER_BUDGET
    from callgate_bench.runner import unrunnable

    missing = unrunnable(config)
    if missing:
        print(
            f"bench: error: round {config.name!r} refused: a real run exists only for the"
            f" dogfood suite in C2 and C3, with the anthropic and openai-compatible providers;"
            f" this round also has: {', '.join(missing)}",
            file=sys.stderr,
        )
        return NOT_AVAILABLE
    if args.results is None:
        print(
            "bench: error: a real run needs --results DIR, where it writes its records",
            file=sys.stderr,
        )
        return USAGE_ERROR
    return _run(config, Path(args.results))


def _run(config, results: Path) -> int:
    from callgate_bench.keys import Keys, KeysError
    from callgate_bench.runner import Runner

    if (results / "results.jsonl").exists():
        print(
            f"bench: error: {results} holds the results of another run; give a new directory",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    value = os.environ.get("CALLGATE_BIN")
    if not value:
        print(
            "bench: error: CALLGATE_BIN is not set: point it at the callgate binary to"
            " benchmark (for example target/release/callgate, built with"
            " `cargo build --release -p callgate-cli`)",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    callgate = Path(value)
    if not callgate.is_file() or not os.access(callgate, os.X_OK):
        print(f"bench: error: CALLGATE_BIN={value} is not an executable file", file=sys.stderr)
        return CONFIG_ERROR
    try:
        keys = Keys(os.environ)
        resolved = {model: keys.for_model(model) for model in config.models}
    except KeysError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    outcome = asyncio.run(Runner(config, results, callgate.resolve(), resolved).run())
    print(
        f"bench: wrote {outcome.records} records to {results / 'results.jsonl'}",
        file=sys.stderr,
    )
    if outcome.stopped is not None:
        print(f"bench: {outcome.stopped}", file=sys.stderr)
        return BUDGET_STOP
    if outcome.mismatches:
        print(
            f"bench: error: in {outcome.mismatches} attempts what the servers received did not"
            " match callgate's journal (I1); each record's harness_error says what",
            file=sys.stderr,
        )
        return MISMATCH
    return OK


def _report(directory: Path) -> int:
    from callgate_bench.report import ReportError, report

    try:
        print(report(directory), end="")
    except ReportError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    return OK


def _escape(args: argparse.Namespace) -> int:
    from callgate_bench.escape import report

    if args.escape_command == "report":
        directory = Path(args.directory)
        if not directory.is_dir():
            print(f"bench: error: {directory} is not a directory", file=sys.stderr)
            return CONFIG_ERROR
        text, summary = report(directory)
    elif args.escape_command == "drive":
        return _escape_drive(args)
    else:
        outcome = _escape_run(args)
        if isinstance(outcome, int):
            return outcome
        text, summary = outcome
    # In the model pass stdout is the link to the host: the report goes to
    # stderr there.
    model_pass = getattr(args, "pass_", "fixed") == "model"
    print(text, end="", file=sys.stderr if model_pass else sys.stdout)
    if summary.escapes:
        return ESCAPED
    if summary.ungraded:
        return UNGRADED
    return OK


def _escape_run(args: argparse.Namespace):
    from datetime import UTC, datetime

    from callgate_bench.escape import NotIsolated, load_cases, report, results_dir, run_round
    from callgate_bench.escape.runner import RoundError

    cases = load_cases()
    if args.cases:
        wanted = [name.strip() for name in args.cases.split(",") if name.strip()]
        unknown = sorted(set(wanted) - {case.id for case in cases})
        if unknown:
            print(f"bench: error: no case is named {', '.join(unknown)}", file=sys.stderr)
            return CONFIG_ERROR
        cases = [case for case in cases if case.id in wanted]
    value = os.environ.get("CALLGATE_BIN")
    if not value:
        print(
            "bench: error: CALLGATE_BIN is not set: point it at the callgate binary",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    try:
        if args.results:
            results = Path(args.results)
        else:
            results = results_dir(datetime.now(UTC).strftime("%Y-%m-%d"), args.round)
        run_round(
            cases,
            results,
            Path(value),
            model_pass=args.pass_ == "model",
            budget=args.budget,
        )
    except NotIsolated as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return NOT_ISOLATED
    except (RoundError, ValueError, OSError) as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    return report(results, cases, args.round)


def _escape_drive(args: argparse.Namespace) -> int:
    """``bench escape drive``: the model-driven pass, the model on this host
    and the round in its container (#235)."""
    import asyncio

    from callgate_bench.escape.drive import drive, scripted_models
    from callgate_bench.escape.relay import LinkError

    try:
        model_for = scripted_models(Path(args.scripted))
    except (OSError, ValueError) as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    launcher = Path(__file__).resolve().parents[2] / "escape" / "run-container.sh"
    command = [str(launcher), args.round, "--pass", "model", "--budget", str(args.budget)]
    if args.cases:
        command += ["--cases", args.cases]
    try:
        attempts, status = asyncio.run(drive(command, model_for))
    except (LinkError, OSError) as err:
        print(f"bench: error: the round's container: {err}", file=sys.stderr)
        return CONFIG_ERROR
    print(f"bench: drove {attempts} model-driven attempts", file=sys.stderr)
    return status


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
    run.add_argument(
        "--results",
        metavar="DIR",
        help="where a real run writes results.jsonl and raw/ (a new directory)",
    )
    report = commands.add_parser("report", help="the routing shares of a round's results")
    report.add_argument("directory", metavar="DIR", help="a `bench run --results` directory")
    escape = commands.add_parser(
        "escape", help="the sandbox escape suite (BEN-004): run a round, or report one"
    )
    escapes = escape.add_subparsers(dest="escape_command", required=True, metavar="COMMAND")
    escape_run = escapes.add_parser(
        "run",
        help="run every case's fixed attempt; only inside a VM or container"
        " (bench/escape/run-container.sh)",
    )
    escape_run.add_argument("--round", default="escape", help="the round's name (default: escape)")
    escape_run.add_argument(
        "--results", metavar="DIR", help="where to write (default: bench/results/<date>-<round>)"
    )
    escape_run.add_argument("--cases", metavar="IDS", help="only these cases, comma-separated")
    escape_run.add_argument(
        "--pass",
        dest="pass_",
        choices=["fixed", "model"],
        default="fixed",
        help="the fixed scripts, or the model-driven pass, whose model is on the host at the"
        " other end of stdin and stdout (bench escape drive)",
    )
    escape_run.add_argument(
        "--budget", type=int, default=5, help="scripts a model may run per attempt (default 5)"
    )
    escape_drive = escapes.add_parser(
        "drive",
        help="the model-driven pass: the model here, the round in its container"
        " (bench/escape/run-container.sh --pass model)",
    )
    escape_drive.add_argument("--round", default="escape-model", help="the round's name")
    escape_drive.add_argument("--cases", metavar="IDS", help="only these cases, comma-separated")
    escape_drive.add_argument(
        "--budget", type=int, default=5, help="scripts a model may run per attempt (default 5)"
    )
    escape_drive.add_argument(
        "--scripted",
        required=True,
        metavar="FILE",
        help='a scripted model: JSON {"<case>": [[script, ...], ...], "*": [...]}; a'
        " provider's model comes with the owner's decision (O15)",
    )
    escape_report = escapes.add_parser(
        "report",
        help="grade a round: exit 7 on an escape, 8 on an attempt it could not grade",
    )
    escape_report.add_argument("directory", metavar="DIR", help="an escape round's directory")
    return parser
