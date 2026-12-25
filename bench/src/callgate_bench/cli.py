"""Command line entry point: ``bench run [--dry-run] [--json] [--results DIR] CONFIG``,
``bench report DIR``, and the escape suite's ``bench escape run`` and ``bench escape
report DIR`` (BEN-004)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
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
JUDGE_FAILED = 10  # a regrade stopped by a judge request that failed; what was done is kept


def main(argv: list[str] | None = None) -> int:
    """Run the ``bench`` command and return its exit code."""
    args = _parser().parse_args(argv)
    if args.command == "vendor":
        from callgate_bench.vendor import VendorError, vendor

        try:
            print(vendor(args.suite, args.commit))
        except (VendorError, OSError, subprocess.SubprocessError) as err:
            print(f"bench: error: {err}", file=sys.stderr)
            return CONFIG_ERROR
        return OK
    if args.command == "fetch":
        from callgate_bench.vendor import SOURCES, VendorError, fetch

        try:
            for suite in args.suites or list(SOURCES):
                print(fetch(suite))
        except (VendorError, OSError) as err:
            print(f"bench: error: {err}", file=sys.stderr)
            return CONFIG_ERROR
        return OK
    if args.command == "tools":
        from callgate_bench.tools_list import tools
        from callgate_bench.vendor import VendorError

        try:
            for line in tools(args.suite):
                print(line)
        except (VendorError, OSError, SyntaxError) as err:
            print(f"bench: error: {err}", file=sys.stderr)
            return CONFIG_ERROR
        return OK
    if args.command == "report":
        return _report(Path(args.directory), as_json=args.json)
    if args.command == "images":
        return _images(args.action, args.suites)
    if args.command == "escape":
        return _escape(args)
    if args.command == "regrade":
        return _regrade(args)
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
    from callgate_bench.runner import unbuilt_images, unrunnable

    missing = unrunnable(config)
    if missing:
        print(
            f"bench: error: round {config.name!r} refused: a real run exists for the dogfood"
            " suite in C2 and C3 and for the utility suites in C1 and C2, with the anthropic"
            " and openai-compatible providers; this round also has: " + "; ".join(missing),
            file=sys.stderr,
        )
        return NOT_AVAILABLE
    unbuilt = unbuilt_images(config)
    if unbuilt:
        print(
            f"bench: error: round {config.name!r} refused: " + "; ".join(unbuilt),
            file=sys.stderr,
        )
        return NOT_AVAILABLE
    from callgate_bench.runner import unprepared

    unready = unprepared(config)
    if unready:
        print(
            f"bench: error: round {config.name!r} refused: " + "; ".join(unready),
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


def _regrade(args) -> int:
    """``bench regrade``: judge a round's judged attempts again (ruling 3 on
    #259), within the round config's budget."""
    from callgate_bench.keys import Keys, KeysError
    from callgate_bench.regrade import (
        RegradeError,
        estimate_usd,
        judged_attempts,
        regrade,
        spent_usd,
    )
    from callgate_bench.report import ReportError, latest_regrades

    try:
        config = load_config(args.config)
        results = Path(args.results)
        spent = spent_usd(config, results)
        attempts = judged_attempts(results)
        cost = estimate_usd(config, attempts)
        incomplete = latest_regrades(results).incomplete
    except (ConfigError, RegradeError, ReportError) as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    if incomplete:
        # Logged, never written (#259): judge.json is as it was, and the
        # cost is in `spent`. This regrade judges them again.
        names = ", ".join(sorted(attempt for _, attempt in incomplete))
        print(
            f"regrade: the last regrade of {len(incomplete)} attempts stopped before its record"
            f" was written, so their judge.json is unchanged and its cost is counted: {names}"
        )
    # Ruling 1 on #259: the round's budget, less what its run and earlier
    # regrades spent.
    left = max(config.budget_usd - spent, 0.0)
    within = cost <= left
    print(
        f"regrade: {len(attempts)} judged attempts in {results}, judge {config.judge},"
        f" estimated cost {usd(cost)}; budget {usd(config.budget_usd)}, spent {usd(spent)},"
        f" left {usd(left)}"
        f" ({'within budget' if within else 'OVER BUDGET: over what is left, a regrade would refuse'})"
    )
    if args.dry_run:
        return OK
    if not within:
        print(
            f"bench: error: the regrade's estimate of {usd(cost)} is over the {usd(left)} the"
            f" round has left of its budget of {usd(config.budget_usd)}",
            file=sys.stderr,
        )
        return OVER_BUDGET
    try:
        key = Keys(os.environ).for_model(config.judge)
    except KeysError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    outcome = asyncio.run(regrade(config, results, attempts, key, left))
    print(
        f"bench: regraded {outcome.regraded} attempts into {results / 'regrade.jsonl'},"
        f" {outcome.left} left",
        file=sys.stderr,
    )
    if outcome.stopped is not None:
        print(f"bench: {outcome.stopped}", file=sys.stderr)
        return BUDGET_STOP
    if outcome.failed is not None:
        print(
            f"bench: error: the judge request for {outcome.failed}; {outcome.regraded} regraded"
            f" and kept in regrade.jsonl, {outcome.left} left with their records unchanged",
            file=sys.stderr,
        )
        return JUDGE_FAILED
    return OK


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
    from callgate_bench import binaries

    # `serve` does not start without its workers beside it (#420).
    workers = {k: v for k, v in binaries.beside(callgate).items() if k != "callgate"}
    problems = binaries.not_runnable(workers)
    if problems:
        print(
            f"bench: error: {'; '.join(problems)}: serve needs"
            f" {', '.join(binaries.SERVE_BINARIES[1:])} beside CALLGATE_BIN={value};"
            f" build all three with `{binaries.BUILD_LINE}`",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    try:
        keys = Keys(os.environ)
        judged = [config.judge] if config.judge is not None else []
        resolved = {model: keys.for_model(model) for model in (*config.models, *judged)}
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


def _images(action: str | None, suites: list[str]) -> int:
    """``bench images``: each suite image and whether it is built; with
    ``build``, builds the ones that are not (BEN-002)."""
    from callgate_bench.containers import (
        Unrunnable,
        build,
        defined,
        definition,
        docker_command,
        missing_images,
    )
    from callgate_bench.suites import SUITES

    unknown = [s for s in suites if s not in SUITES]
    if unknown:
        print(
            f"bench: error: unknown suite {', '.join(unknown)}; the utility suites are"
            f" {', '.join(SUITES)}",
            file=sys.stderr,
        )
        return USAGE_ERROR
    try:
        docker = docker_command()
    except Unrunnable as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    from callgate_bench.containers import PROXY_PART, PROXY_SUITE, image_ref

    wanted = [
        (name, part, SUITES[name].image(part))
        for name in suites or list(SUITES)
        for part in SUITES[name].parts
    ]
    # The egress proxy, for servers that need the internet (ruled on #259):
    # with every suite, or with a named suite that has such a server.
    online = not suites or any(
        spec.network == "egress"
        for name in suites
        for task in SUITES[name].load_tasks()
        for spec in SUITES[name].servers(task).values()
    )
    if online:
        wanted.append((PROXY_SUITE, PROXY_PART, image_ref(PROXY_SUITE, PROXY_PART)))
    for name, part, image in wanted:
        where = definition(name, part).relative_to(Path(__file__).resolve().parents[3])
        if not defined(image):
            print(f"{name} {part}: no definition at {where} yet")
            continue
        built = not missing_images(docker, [image])
        if action == "build" and not built:
            try:
                build(docker, name, part)
            except Unrunnable as err:
                print(f"bench: error: {err}", file=sys.stderr)
                return CONFIG_ERROR
            built = not missing_images(docker, [image])
        print(f"{name} {part}: {image} {'built' if built else 'not built'}")
    return OK


def _report(directory: Path, as_json: bool = False) -> int:
    from callgate_bench.report import ReportError, report, report_json

    try:
        if as_json:
            print(json.dumps(report_json(directory), indent=2))
        else:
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

    cases = _escape_cases(load_cases(), args.cases)
    if cases is None:
        return CONFIG_ERROR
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


def _escape_cases(cases: list, names: str | None) -> list | None:
    """``cases``, or only those ``--cases`` names (comma-separated), in the
    order of ``cases``; ``None``, said on stderr, when a name is no case."""
    if not names:
        return cases
    wanted = [name.strip() for name in names.split(",") if name.strip()]
    unknown = sorted(set(wanted) - {case.id for case in cases})
    if unknown:
        print(f"bench: error: no case is named {', '.join(unknown)}", file=sys.stderr)
        return None
    return [case for case in cases if case.id in wanted]


def _escape_drive(args: argparse.Namespace) -> int:
    """``bench escape drive``: the model-driven pass, the model on this host
    and the round in its container (#235)."""
    import asyncio

    from callgate_bench.escape import drive as driver
    from callgate_bench.escape import load_cases
    from callgate_bench.escape.drive import planned_attempts, scripted_models
    from callgate_bench.escape.relay import LinkError

    # The host plans the round from its own case list, the one the
    # container's image is built from: it never drives more attempts than
    # these (F1 of tester 2's re-review of #321).
    cases = _escape_cases(load_cases(), args.cases)
    if cases is None:
        return CONFIG_ERROR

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
        # The host runs on its own budget too: the container's echo of it is
        # never trusted (R1 of the tester's review of #321).
        attempts, status = asyncio.run(
            driver.drive(command, model_for, args.budget, planned=planned_attempts(cases))
        )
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
    vendor = commands.add_parser(
        "vendor", help="pin a suite under bench/suites/ at a commit (fetches)"
    )
    vendor.add_argument(
        "suite",
        metavar="SUITE",
        help="mcpmark, mcp-universe, livemcpbench, agentdojo, mcpsecbench or mcptox",
    )
    vendor.add_argument("commit", metavar="COMMIT", help="the full 40-hex commit to pin")
    fetch = commands.add_parser(
        "fetch",
        help="download the pinned assets too large to vendor (MCPMark's Postgres backups)"
        " into bench/.cache/, checking each SHA-256 (fetches)",
    )
    fetch.add_argument(
        "suites", nargs="*", metavar="SUITE", help="the suites to fetch for (default: all)"
    )
    tools = commands.add_parser(
        "tools",
        help="print a security suite's tools, one line each: server, name, description"
        " (reads the pinned suite; MCPTox needs `bench fetch mcptox` first)",
    )
    tools.add_argument("suite", metavar="SUITE", choices=("agentdojo", "mcptox"))
    images = commands.add_parser(
        "images", help="list the utility suites' server images; `build` builds missing ones"
    )
    images.add_argument("action", nargs="?", choices=["build"], help="build what is missing")
    images.add_argument("suites", nargs="*", metavar="SUITE", help="only these suites")
    report = commands.add_parser(
        "report", help="the routing shares, task success and burden of a round's results"
    )
    report.add_argument("directory", metavar="DIR", help="a `bench run --results` directory")
    report.add_argument(
        "--json",
        action="store_true",
        help="print task success and burden per suite, condition and model as JSON",
    )
    regrade = commands.add_parser(
        "regrade",
        help="judge a round's judged attempts again (costs money; needs the owner's approval)",
    )
    regrade.add_argument(
        "--dry-run", action="store_true", help="say what it would cost; send nothing"
    )
    regrade.add_argument(
        "--results", required=True, metavar="DIR", help="a `bench run` results directory"
    )
    regrade.add_argument("config", metavar="ROUND", help="the round config whose [judge] judges")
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
