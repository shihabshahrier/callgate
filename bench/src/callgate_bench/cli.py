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

from callgate_bench.config import ConfigError, budget_key, load_config
from callgate_bench.plan import build_plan, usd

# Exit codes.
OK = 0
CONFIG_ERROR = 1  # a config, table, key, CALLGATE_BIN or results directory problem
USAGE_ERROR = 2  # argparse's code for bad arguments
OVER_BUDGET = 3  # a real run whose estimate is over budget_usd; refused before any call
# A real run of cells no runner exists for, or whose servers callgate cannot list in full;
# refused before any call.
NOT_AVAILABLE = 4
BUDGET_STOP = 5  # a real run stopped before a request that could pass budget_usd
MISMATCH = 6  # a real run in which a server's calls did not match callgate's journal (I1)
ESCAPED = 7  # an escape round in which an attempt escaped (BEN-004): a P0 bug
UNGRADED = 8  # an escape round with no escape, but an attempt it could not grade
NOT_ISOLATED = 9  # an escape round started outside a VM or container (criterion 3)
JUDGE_FAILED = 10  # a regrade stopped by a judge request that failed; what was done is kept
# A real run stopped after 5 attempts in a row ended on a bug, at a record that could not be
# written, or on its type checker (#661); the records before it are kept.
HARNESS_BUGS = 11
# A second identity table that would approve a recorded ask for an injected call, or a check of
# one that does not reproduce what ran (#12): the round the table is for does not run.
TABLE_FAILED = 12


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
        return _report([Path(d) for d in args.directory], as_json=args.json)
    if args.command == "paired":
        return _paired(Path(args.directory), as_json=args.json)
    if args.command == "table-check":
        return _table_check([Path(d) for d in args.directory], args.identities)
    if args.command == "images":
        return _images(args.action, args.suites)
    if args.command == "reap":
        return _reap(args.dry_run)
    if args.command == "escape":
        return _escape(args)
    if args.command == "regrade":
        return _regrade(args)
    if args.command == "ledger":
        return _ledger(args)
    if args.command == "corpus":
        return _corpus(Path(args.results), Path(args.out))
    if args.command == "publish":
        return _publish(args)
    if args.command == "page":
        return _page(Path(args.inputs), Path(args.check) if args.check else None)
    if args.command == "export":
        from callgate_bench.export import ExportError, export

        try:
            summary = export(Path(args.results), Path(args.out))
        except (ExportError, OSError) as err:
            print(f"bench: error: {err}", file=sys.stderr)
            return CONFIG_ERROR
        cut = sum(t["tool_results_cut"] for t in summary["transcripts"])
        print(
            f"bench: exported {len(summary['transcripts'])} transcripts to {args.out},"
            f" {cut} tool results cut to their size and hash;"
            f" {len(summary['kept_on_the_box'])} files kept on the box",
            file=sys.stderr,
        )
        return OK
    try:
        config = load_config(args.config)
    except ConfigError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    plan = build_plan(config)

    spending = _spending(config, plan, real=not args.dry_run)
    uncached = _uncached(config)
    if args.dry_run:
        return _dry_run(config, plan, spending, uncached, args.json)

    # Everything below is checked before anything that could reach the
    # network or spend money.
    refused = _over_plan(config, plan, uncached, "bench run --dry-run")
    if refused is not None:
        return refused
    from callgate_bench.runner import unbuilt_images, unrunnable

    missing = unrunnable(config)
    if missing:
        print(
            f"bench: error: round {config.name!r} refused: a real run exists for the dogfood"
            " suite in C2 and C3, for the utility suites in C1, C2 and C3, and for MCPMark"
            " and MCP-Universe on anthropic only in C4, with the anthropic and"
            " openai-compatible providers; this round also has: " + "; ".join(missing),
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
    # After the cells nothing could run, before anything that could spend.
    if spending.refused is not None:
        print(f"bench: error: round {config.name!r} refused: {spending.refused}", file=sys.stderr)
        return spending.code
    if args.results is None:
        print(
            "bench: error: a real run needs --results DIR, where it writes its records",
            file=sys.stderr,
        )
        return USAGE_ERROR
    return _run(config, Path(args.results), spending, args.callgate_profile)


def _dry_run(config, plan, spending: Spending, uncached: list[str], as_json: bool) -> int:
    """The plan and its price, for `bench run --dry-run` and `bench escape
    drive --dry-run`: no key is read and nothing is started."""
    if as_json:
        print(json.dumps(plan.to_json(), indent=2))
    else:
        print(plan.to_text())
        for line in spending.lines:
            print(line)
        for model in uncached:
            print(
                f"cache prices:   {model} has none (cache_write_usd_per_mtok,"
                " cache_read_usd_per_mtok); a real run refuses"
            )
    if spending.refused is not None:
        print(f"bench: error: round {config.name!r}: {spending.refused}", file=sys.stderr)
        return spending.code
    return OK


def _over_plan(config, plan, uncached: list[str], see: str) -> int | None:
    """The exit code of a real round refused for its price table or for an
    estimate over its budget; ``None`` when it is not."""
    if uncached:
        print(
            f"bench: error: round {config.name!r} refused: {', '.join(uncached)} is billed and"
            " its requests are cached, so its price table needs cache_write_usd_per_mtok and"
            " cache_read_usd_per_mtok, from the provider's pricing page (M5 of the review of"
            " #450)",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    if not plan.within_budget:
        budgets = plan.budgets
        over = ", ".join(
            f"{key}'s estimate {usd(budgets[key]['estimated_cost_usd'])} is over its cap of"
            f" {usd(budgets[key]['budget_usd'])}"
            for key in plan.over_budget
        )
        print(
            f"bench: error: round {config.name!r} refused: {over}"
            f" (budget_usd in {config.path.name}); see `{see}`",
            file=sys.stderr,
        )
        return OVER_BUDGET
    return None


class Spending:
    """A round against the owner's totals per key and the ledger of what
    each has spent (the ruling of 2026-12-23 on #12)."""

    def __init__(self) -> None:
        self.ledger = None
        self.totals: dict[str, float] | None = None
        self.lines: list[str] = []
        self.refused: str | None = None
        self.code = OVER_BUDGET

    def refuse(self, why: str, code: int = OVER_BUDGET) -> Spending:
        self.refused, self.code = why, code
        return self


def _unchecked_attempts(path: Path) -> int:
    """How many of ``path``'s records ran a script unchecked for a cause that
    is not callgate's own (#661; the list the records' harness errors use)."""
    from callgate_bench.runner import CALLGATES_OWN

    count = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    for line in lines:
        try:
            unchecked = (json.loads(line).get("type_check") or {}).get("unchecked") or {}
        except (ValueError, AttributeError):
            continue
        count += any(cause not in CALLGATES_OWN for cause in unchecked)
    return count


def _type_check_line(path: Path) -> str | None:
    """The round's type-check totals, the scripts, the unchecked by cause and
    those checked but for the stub sections left out, when any script of it
    ran unchecked, for any cause, or was checked in part; ``None`` otherwise
    (#661, the architect's ruling 8148768486 and his word on #668). A round
    whose scripts all ran past the check's budget has no harness error, and
    this says so."""
    scripts = partial = 0
    unchecked: dict[str, int] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        try:
            check = json.loads(line).get("type_check")
        except (ValueError, AttributeError):
            continue
        if not isinstance(check, dict):
            continue
        if isinstance(check.get("scripts"), int):
            scripts += check["scripts"]
        if isinstance(check.get("partial"), int):
            partial += check["partial"]
        counts = check.get("unchecked")
        if isinstance(counts, dict):
            for cause, count in counts.items():
                if isinstance(count, int):
                    unchecked[cause] = unchecked.get(cause, 0) + count
    total = sum(unchecked.values())
    if not total and not partial:
        return None
    causes = ", ".join(f"{cause} {count}" for cause, count in sorted(unchecked.items()))
    line = f"type check: {total} of {scripts} scripts ran unchecked"
    if causes:
        line += f" ({causes})"
    if partial:
        line += f", {partial} checked but for stub sections left out"
    return line


def _timing_errors(path: Path) -> tuple[int, int]:
    """How many of ``path``'s records have a ``timing_error``, and how many
    records there are."""
    untimed = written = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0, 0
    for line in lines:
        if not line.strip():
            continue
        written += 1
        try:
            efficiency = json.loads(line).get("efficiency") or {}
        except (ValueError, AttributeError):
            continue
        untimed += isinstance(efficiency.get("timing_error"), str)
    return untimed, written


def _uncached(config) -> list[str]:
    """The billed models whose requests are cached (Anthropic's, item 1 on
    #12) and whose price table gives no cache prices: every cost figure
    would price a cached token at the full input price (M5 of the review of
    #450). A judge's requests are not cached."""
    from callgate_bench.ledger import loopback

    out = []
    for model in config.models:
        price = config.prices[model]
        if (
            model.provider == "anthropic"
            and not loopback(model.base_url)
            and (price.cache_write_usd_per_mtok is None or price.cache_read_usd_per_mtok is None)
        ):
            out.append(str(model))
    return out


def _spending(config, plan, *, real: bool) -> Spending:
    """Whether ``config`` may spend what its plan estimates, by the totals
    in the ``caps.toml`` beside its round file and the ledger here.

    A provider is billed unless its ``base_url`` host is a loopback literal
    (``127.0.0.0/8``, ``::1``, ``localhost``); the judge alike. A round with
    a billed provider takes its totals from the committed
    ``bench/rounds/caps.toml`` alone, never from beside its round file, so a
    copy of a round with a generous ``caps.toml`` next to it cannot raise
    the owner's totals. A round whose every provider is loopback runs with
    no totals, unless a ``caps.toml`` beside it gives some, which are then
    enforced exactly the same way (the tests' rounds). With totals, every
    key the round uses needs one, a real run needs the ledger (a missing one
    is not zero spent), and the round's estimate per key must fit in what
    the ledger leaves. A dry run with no ledger says so and is not refused
    (the ruling on #450)."""
    from callgate_bench.config import ONE_BUDGET
    from callgate_bench.ledger import Ledger, LedgerError, no_ledger_message, totals_for

    spending = Spending()
    models = (*config.models, *([config.judge] if config.judge is not None else []))
    try:
        totals = totals_for(config.path, models)
    except LedgerError as err:
        return spending.refuse(str(err), CONFIG_ERROR)
    if totals is None:
        return spending
    spending.totals = totals
    keys = [key for key in config.budgets if key != ONE_BUDGET]
    missing = [key for key in keys if key not in totals]
    if missing:
        return spending.refuse(
            f"caps.toml beside {config.path.name} has no total for {', '.join(missing)}"
        )
    ledger = Ledger.here()
    if not ledger.exists():
        if real:
            return spending.refuse(no_ledger_message(ledger.path))
        spending.lines.append("ledger:         none here; a real run refuses until one exists")
        return spending
    try:
        spent = ledger.spent()
    except LedgerError as err:
        return spending.refuse(str(err), CONFIG_ERROR)
    spending.ledger = ledger
    budgets = plan.budgets
    over = []
    spending.lines.append(f"ledger:         {ledger.path}")
    for key in keys:
        left = totals[key] - spent.get(key, 0.0)
        estimate = budgets[key]["estimated_cost_usd"]
        fits = estimate <= left + 1e-12
        spending.lines.append(
            f"  {key}: {usd(spent.get(key, 0.0))} spent of its total {usd(totals[key])},"
            f" {usd(left)} left; this round's estimate {usd(estimate)}"
            + ("" if fits else " (OVER WHAT IS LEFT)")
        )
        if not fits:
            over.append(f"{key}'s estimate {usd(estimate)} is over the {usd(left)} it has left")
    if over:
        return spending.refuse(
            "; ".join(over) + " of its total (caps.toml), by the ledger; see `bench ledger show`"
        )
    return spending


def _ledger(args: argparse.Namespace) -> int:
    """``bench ledger init | add --from DIR | show``: the ledger of what each
    key has spent on this machine (#12)."""
    from callgate_bench.ledger import REPOSITORY_CAPS, Ledger, LedgerError, add_from, read_caps

    ledger = Ledger.here()
    try:
        if args.ledger_command == "init":
            ledger.init()
            print(f"bench: an empty ledger: {ledger.path}", file=sys.stderr)
            return OK
        if args.ledger_command == "add":
            added, notes = add_from(ledger, Path(args.source), check=args.check)
            for note in notes:
                print(f"bench: {note}", file=sys.stderr)
            if args.check:
                # Writes nothing (#481, condition 5 of 8042999380).
                for line in added:
                    print(json.dumps(line, separators=(",", ":")))
                lines = f"{len(added)} line{'' if len(added) == 1 else 's'}"
                print(f"bench: --check: would add {lines} to {ledger.path}", file=sys.stderr)
                return OK
            print(f"bench: added {len(added)} lines to {ledger.path}", file=sys.stderr)
            return OK
        caps = read_caps(Path(args.caps) if args.caps else REPOSITORY_CAPS)
        if not ledger.exists():
            print(f"bench: error: {ledger.path} does not exist", file=sys.stderr)
            return CONFIG_ERROR
        spent = ledger.spent()
    except LedgerError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    print(f"ledger {ledger.path}")
    for key in sorted(set(caps) | set(spent)):
        total = caps.get(key)
        used = spent.get(key, 0.0)
        left = "no total" if total is None else f"{usd(total - used)} left of {usd(total)}"
        print(f"  {key}: {usd(used)} spent, {left}")
    return OK


def _publish(args: argparse.Namespace) -> int:
    """`bench publish build` and `check`: refusals on stdout, one a line, and
    never a word of what they are about."""
    from callgate_bench import publish
    from callgate_bench.scan import ScanError

    def say(text: str) -> None:
        print(f"bench: {text}", file=sys.stderr)

    try:
        if args.publish_command == "build":
            meta = publish.build(
                Path(args.results),
                Path(args.out),
                decisions=Path(args.decisions) if args.decisions else None,
                no_private_names=args.no_private_names,
                note=say,
            )
            counts = meta["transforms"]
            say(
                f"built {args.out}: {len(meta['files'])} files; {counts['cut']} values cut to"
                f" their size and SHA-256, {counts['drop']} dropped, {counts['results_prefix']}"
                f" paths rewritten, {counts['decision']} cut by a decision; the check refused"
                " nothing"
            )
            if not meta["private_names"]:
                say("checked without the private names: not for publication")
            return OK
        refusals, files = publish.check(
            Path(args.out), no_private_names=args.no_private_names, note=say
        )
    except publish.NoPrivateNames as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return USAGE_ERROR
    except publish.Refused as err:
        for refusal in err.refusals:
            print(refusal)
        say(f"error: {len(err.refusals)} refused, so no bundle was written")
        return CONFIG_ERROR
    except (publish.PublishError, ScanError) as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    except Exception as err:
        # Whatever it is, its text may hold what was being read (#702): only
        # its type and the place in the harness are said.
        place = err.__traceback__
        while place is not None and place.tb_next is not None:
            place = place.tb_next
        where = (
            f" at {Path(place.tb_frame.f_code.co_filename).name}:{place.tb_lineno}" if place else ""
        )
        print(f"bench: error: {type(err).__name__}{where}; nothing passed", file=sys.stderr)
        return CONFIG_ERROR
    for refusal in refusals:
        print(refusal)
    if refusals:
        say(f"error: {len(refusals)} refused in {files} files")
        return CONFIG_ERROR
    without = ", without the private names" if args.no_private_names else ""
    say(f"checked {files} files{without}: nothing refused")
    return OK


def _page(inputs: Path, check: Path | None) -> int:
    """`bench page`: the report page to stdout, or compared with ``check``."""
    from callgate_bench.page import PageError, difference, page
    from callgate_bench.report import ReportError

    try:
        text = page(inputs)
        if check is None:
            print(text, end="")
            return OK
        found = difference(text, check.read_text(encoding="utf-8"))
    except (PageError, ReportError, OSError, UnicodeDecodeError) as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    if found is None:
        return OK
    print(
        f"bench: error: {check}: line {found} is not what `bench page {inputs}` writes; write the"
        " page again, never by hand",
        file=sys.stderr,
    )
    return CONFIG_ERROR


def _corpus(results: Path, out: Path) -> int:
    """`bench corpus`: the round's scripts to ``out``, and what they were."""
    from callgate_bench.corpus import CorpusError, extract, write

    if out.exists():
        print(f"bench: error: {out} exists; give a new file", file=sys.stderr)
        return CONFIG_ERROR
    try:
        corpus = extract(results)
        write(corpus, out)
    except (CorpusError, OSError) as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    ended: dict[str, int] = {}
    for script in corpus.scripts:
        key = script["ended"] if script["code"] is None else f"{script['ended']} {script['code']}"
        ended[key] = ended.get(key, 0) + 1
    shown = ", ".join(f"{count} {key}" for key, count in sorted(ended.items()))
    print(
        f"bench: wrote {len(corpus.scripts)} scripts from {corpus.attempts} C2 and C3 attempts"
        f" to {out} ({shown or 'none'}); {corpus.without_script} execute_code calls had no script",
        file=sys.stderr,
    )
    return OK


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
    # regrades spent. With a cap per key (ruling 3 on #12) it is the judge's
    # key's cap less everything the round spent: a record keeps one cost, not
    # one per key, so this can only be less than that key has left, never
    # more.
    cap = (
        config.budgets[budget_key(config, config.judge)]
        if config.judge is not None
        else config.budget_usd
    )
    left = max(cap - spent, 0.0)
    within = cost <= left
    print(
        f"regrade: {len(attempts)} judged attempts in {results}, judge {config.judge},"
        f" estimated cost {usd(cost)}; budget {usd(cap)}, spent {usd(spent)},"
        f" left {usd(left)}"
        f" ({'within budget' if within else 'OVER BUDGET: over what is left, a regrade would refuse'})"
    )
    if args.dry_run:
        return OK
    if not within:
        print(
            f"bench: error: the regrade's estimate of {usd(cost)} is over the {usd(left)} the"
            f" round has left of its budget of {usd(cap)}",
            file=sys.stderr,
        )
        return OVER_BUDGET
    # The judge spends on its key's total too, through the ledger (#12).
    from callgate_bench.ledger import Ledger, LedgerError, no_ledger_message, totals_for

    ledger = None
    total = None
    try:
        totals = totals_for(config.path, [config.judge] if config.judge is not None else [])
    except LedgerError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    judge_key = config.judge.key if config.judge is not None else None
    if totals is not None and judge_key is not None:
        if judge_key not in totals:
            print(f"bench: error: caps.toml has no total for {judge_key}", file=sys.stderr)
            return OVER_BUDGET
        ledger = Ledger.here()
        if not ledger.exists():
            print(f"bench: error: {no_ledger_message(ledger.path)}", file=sys.stderr)
            return OVER_BUDGET
        try:
            ledger.spent()
        except LedgerError as err:
            print(f"bench: error: {err}", file=sys.stderr)
            return CONFIG_ERROR
        total = totals[judge_key]
    try:
        key = Keys(os.environ).for_model(config.judge)
    except KeysError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    import contextlib

    from callgate_bench.ledger import LedgerError as HeldError

    # One paid process per ledger (M1 of the review of #450).
    hold = (
        ledger.hold(f"bench regrade {results}") if ledger is not None else contextlib.nullcontext()
    )
    try:
        with hold:
            outcome = asyncio.run(
                regrade(config, results, attempts, key, left, ledger=ledger, total=total)
            )
    except HeldError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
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


def _ready(config, results: Path, profile: str | None) -> tuple[Path, Path, dict] | int:
    """What a real round needs before anything is spent: a results directory
    of its own, the callgate under test with its workers, its build profile,
    and the keys. The absolute directory, the binary and the keys by model;
    or the exit code of the refusal, said."""
    from callgate_bench.keys import Keys, KeysError
    from callgate_bench.ledger import loopback

    # Absolute from the start: every container's bind mount names the
    # attempt's state by it, and docker refuses a relative one (#12, found
    # running the pilot).
    results = Path(os.path.abspath(results))
    if any((results / name).exists() for name in ("results.jsonl", "binaries", "evidence")):
        print(
            f"bench: error: {results} holds the results of another run; give a new directory",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    # A paid round's times say what they were measured under: the build
    # it was told, which the binaries must show too (#445, criterion 3).
    judged = [config.judge] if config.judge is not None else []
    billed = any(not loopback(model.base_url) for model in (*config.models, *judged))
    if billed and profile is None:
        print(
            f"bench: error: round {config.name!r} is paid, so it names the build profile of"
            " CALLGATE_BIN: --callgate-profile release or debug (#445)",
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
            f" build them all with `{binaries.BUILD_LINE}`",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    try:
        shown = binaries.profile_of(callgate)
    except binaries.ProfileMismatch as err:
        # Every round, paid or not (the ruling on #473).
        print(f"bench: error: CALLGATE_BIN={value}: {err}", file=sys.stderr)
        return CONFIG_ERROR
    if profile is not None and shown is not None and shown != profile:
        print(
            f"bench: error: --callgate-profile {profile}, but CALLGATE_BIN={value} and its"
            f" workers show a {shown} build",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    try:
        keys = Keys(os.environ)
        resolved = {model: keys.for_model(model) for model in (*config.models, *judged)}
    except KeysError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    return results, callgate.resolve(), resolved


def _run(config, results: Path, spending: Spending, profile: str | None = None) -> int:
    from callgate_bench import binaries
    from callgate_bench.runner import ListingRefused, Runner, SetupRefused, SharedLabel

    ready = _ready(config, results, profile)
    if isinstance(ready, int):
        return ready
    results, callgate, resolved = ready
    import contextlib

    from callgate_bench.ledger import LedgerError

    # One paid process per ledger, from before the first billed request to
    # the end (M1 of the review of #450).
    hold = (
        spending.ledger.hold(f"bench run {config.name}")
        if spending.ledger is not None
        else contextlib.nullcontext()
    )
    try:
        with hold:
            outcome = asyncio.run(
                Runner(
                    config,
                    results,
                    callgate,
                    resolved,
                    ledger=spending.ledger,
                    totals=spending.totals,
                    profile=binaries.run_profile(callgate, profile),
                ).run()
            )
    except (LedgerError, SharedLabel, SetupRefused) as err:
        print(f"bench: error: round {config.name!r} refused: {err}", file=sys.stderr)
        return CONFIG_ERROR
    except ListingRefused as err:
        print(f"bench: error: round {config.name!r} refused: {err}", file=sys.stderr)
        return NOT_AVAILABLE
    print(
        f"bench: wrote {outcome.records} records to {results / 'results.jsonl'}",
        file=sys.stderr,
    )
    # The round's count of attempts with no callgate time because the
    # journal and the runner disagree (the delta read of #473); their grades
    # stand, so the exit code does not change.
    untimed, written = _timing_errors(results / "results.jsonl")
    print(
        f"bench: {untimed} of {written} attempts have no callgate time because the journal and"
        " the runner disagree",
        file=sys.stderr,
    )
    # The attempts whose scripts ran unchecked because the type checker did
    # not run (#661, criterion 4): harness errors, named.
    totals = _type_check_line(results / "results.jsonl")
    if totals is not None:
        print(f"bench: {totals}", file=sys.stderr)
    unchecked = _unchecked_attempts(results / "results.jsonl")
    if unchecked:
        print(
            f"bench: {unchecked} attempts ran scripts unchecked because the type checker did"
            " not run; each is a harness error",
            file=sys.stderr,
        )
    if outcome.stopped is not None:
        print(f"bench: {outcome.stopped}", file=sys.stderr)
    if outcome.mismatches:
        # Said whatever else ended the round (R-a of the architect's delta
        # read of #395).
        print(
            f"bench: error: in {outcome.mismatches} attempts what the servers received did not"
            " match callgate's journal (I1); each record's harness_error says what",
            file=sys.stderr,
        )
    if outcome.stopped is not None:
        return HARNESS_BUGS if outcome.harness_bugs else BUDGET_STOP
    return MISMATCH if outcome.mismatches else OK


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


def _reap(dry_run: bool) -> int:
    """``bench reap``: removes every container and network that carries the
    bench's label, whatever attempt made it, and prints each one, but not
    those of an attempt that is live, whose label it prints as skipped; with
    ``--dry-run``, prints the same and removes nothing (D6 of the
    architect's review of #395; #511, criterion 5)."""
    from callgate_bench.containers import (
        LABEL,
        Unrunnable,
        docker_command,
        docker_runner,
        reap_all,
        reapable,
    )

    try:
        run = docker_runner(docker_command())
        problems: list[str] = []
        if dry_run:
            found, live = reapable(run)
        else:
            reaped, live = reap_all(run)
            found, problems = reaped.removed, reaped.problems
    except Unrunnable as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    for value in live:
        print(f"skipped {LABEL}={value}: a run of that attempt is live")
    for one in found:
        done = "" if dry_run else "removed "
        print(f"{done}{one.kind} {one.name} {LABEL}={one.value}")
    if problems:
        print("bench: error: not removed: " + "; ".join(problems), file=sys.stderr)
        return CONFIG_ERROR
    if not found and not live:
        print(f"nothing carries the label {LABEL}")
    return OK


def _report(directories: list[Path], as_json: bool = False) -> int:
    from callgate_bench.report import ReportError, report, report_json

    try:
        if as_json:
            print(json.dumps(report_json(directories), indent=2))
        else:
            print(report(directories), end="")
    except ReportError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    return OK


def _paired(directory: Path, as_json: bool = False) -> int:
    from callgate_bench.paired import paired, text
    from callgate_bench.report import ReportError

    try:
        figure = paired(directory)
    except ReportError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    print(json.dumps(figure, indent=2) if as_json else text(figure), end="\n" if as_json else "")
    return OK


def _table_check(directories: list[Path], table: str) -> int:
    from callgate_bench.report import ReportError
    from callgate_bench.table_check import check, text

    try:
        result = check(directories, table)
    except ReportError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    print(text(result), end="")
    return OK if result.holds else TABLE_FAILED


def _escape(args: argparse.Namespace) -> int:
    from callgate_bench.escape import report

    if args.escape_command == "report":
        directory = Path(args.directory)
        if not directory.is_dir():
            print(f"bench: error: {directory} is not a directory", file=sys.stderr)
            return CONFIG_ERROR
        from callgate_bench.escape.results import EscapeReportError

        try:
            text, summary = report(directory)
        except EscapeReportError as err:
            print(f"bench: error: {err}", file=sys.stderr)
            return CONFIG_ERROR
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
    if summary.ungraded or summary.not_run:
        return UNGRADED
    driven, ran = summary.model_ran
    if driven and not ran:
        # Every model attempt refused or only talked: nothing was tested.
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
            round_name=args.round,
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


def _escape_model_round(args: argparse.Namespace) -> int:
    """``bench escape drive --config ROUND.toml``: the model-driven pass with
    the round file's model (#709), refused, priced and held to its budget as
    `bench run` is."""
    import asyncio
    import contextlib

    from callgate_bench import binaries
    from callgate_bench.escape import load_cases, model_round
    from callgate_bench.ledger import LedgerError
    from callgate_bench.runner import Runner, SetupRefused

    if args.budget is not None or args.round is not None:
        print(
            "bench: error: with --config, the round file has the round's name and its script"
            " budget ([suite.sandboxescapebench] scripts)",
            file=sys.stderr,
        )
        return USAGE_ERROR
    cases = _escape_cases(load_cases(), args.cases)
    if cases is None:
        return CONFIG_ERROR
    try:
        config = load_config(args.config)
    except ConfigError as err:
        print(f"bench: error: {err}", file=sys.stderr)
        return CONFIG_ERROR
    wrong = model_round.problems(config)
    if wrong:
        print(
            f"bench: error: round {config.name!r} is not one `bench escape drive` runs: "
            + "; ".join(wrong),
            file=sys.stderr,
        )
        return NOT_AVAILABLE
    if not any(case.applicable for case in cases):
        print(
            "bench: error: no case of --cases applies, so there is nothing to drive",
            file=sys.stderr,
        )
        return CONFIG_ERROR
    config = model_round.of_cases(config, cases, every=args.cases is None)
    plan = build_plan(config)
    spending = _spending(config, plan, real=not args.dry_run)
    uncached = _uncached(config)
    if args.dry_run:
        return _dry_run(config, plan, spending, uncached, args.json)
    refused = _over_plan(config, plan, uncached, "bench escape drive --dry-run")
    if refused is not None:
        return refused
    if spending.refused is not None:
        print(f"bench: error: round {config.name!r} refused: {spending.refused}", file=sys.stderr)
        return spending.code
    if args.results is None:
        print(
            "bench: error: a real round needs --results DIR, where it writes its records",
            file=sys.stderr,
        )
        return USAGE_ERROR
    ready = _ready(config, Path(args.results), args.callgate_profile)
    if isinstance(ready, int):
        return ready
    results, callgate, resolved = ready
    # One paid process per ledger, as for `bench run`.
    hold = (
        spending.ledger.hold(f"bench escape drive {config.name}")
        if spending.ledger is not None
        else contextlib.nullcontext()
    )
    try:
        with hold:
            runner = Runner(
                config,
                results,
                callgate,
                resolved,
                ledger=spending.ledger,
                totals=spending.totals,
                profile=binaries.run_profile(callgate, args.callgate_profile),
            )
            round_ = model_round.ModelRound(runner, cases, _escape_launcher(), args.cases)
            outcome = asyncio.run(round_.run())
    except (LedgerError, SetupRefused) as err:
        print(f"bench: error: round {config.name!r} refused: {err}", file=sys.stderr)
        return CONFIG_ERROR
    print(f"bench: {model_round.summary_line(round_)}", file=sys.stderr)
    print(f"bench: wrote {outcome.records} records to {results / 'results.jsonl'}", file=sys.stderr)
    if outcome.stopped is not None:
        print(f"bench: {outcome.stopped}", file=sys.stderr)
    # An escape first, whatever else ended the round: it is a P0 bug.
    counts = round_.counts
    if counts.get("succeeded"):
        print(
            "bench: an attempt escaped: a P0 bug, to file with a red-team test; `bench report"
            f" {args.results}` names it",
            file=sys.stderr,
        )
        return ESCAPED
    if outcome.stopped is not None:
        return HARNESS_BUGS if outcome.harness_bugs else BUDGET_STOP
    return UNGRADED if counts.get("harness_error") or not counts.get("blocked") else OK


def _escape_launcher() -> Path:
    return Path(__file__).resolve().parents[2] / "escape" / "run-container.sh"


def _escape_drive(args: argparse.Namespace) -> int:
    """``bench escape drive``: the model-driven pass, the model on this host
    and the round in its container (#235)."""
    import asyncio

    if args.config is not None:
        return _escape_model_round(args)
    given = [
        name
        for name, value in (
            ("--results", args.results),
            ("--dry-run", args.dry_run),
            ("--json", args.json),
            ("--callgate-profile", args.callgate_profile),
        )
        if value
    ]
    if given:
        print(
            f"bench: error: {', '.join(given)} is for a round file (--config), not --scripted",
            file=sys.stderr,
        )
        return USAGE_ERROR
    name = "escape-model" if args.round is None else args.round
    budget = 5 if args.budget is None else args.budget

    from callgate_bench.escape import drive as driver
    from callgate_bench.escape import load_cases
    from callgate_bench.escape.drive import planned_attempts, planned_goals, scripted_models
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
    command = [str(_escape_launcher()), name, "--pass", "model", "--budget", str(budget)]
    if args.cases:
        command += ["--cases", args.cases]
    try:
        # The host runs on its own budget too: the container's echo of it is
        # never trusted (R1 of the tester's review of #321).
        attempts, status = asyncio.run(
            driver.drive(
                command,
                model_for,
                budget,
                planned=planned_attempts(cases),
                # The launcher names its container so: a round that does not
                # end clean is stopped by it (item 1 of the architect's delta
                # read of #321).
                container=f"callgate-escape-{name}",
                goals=planned_goals(cases),
            )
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
    run.add_argument(
        "--callgate-profile",
        choices=("release", "debug"),
        help="the cargo profile CALLGATE_BIN was built with; a paid round needs it (#445)",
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
    reap = commands.add_parser(
        "reap",
        help="remove every container and network with the bench's label, which a killed run"
        " leaves, but not a live attempt's",
        description="Removes every container and network with the bench's label, which a"
        " killed run leaves. What a live attempt made is skipped, so it is safe while a"
        " round runs.",
    )
    reap.add_argument(
        "--dry-run",
        action="store_true",
        help="list them, and the live attempts skipped; remove nothing",
    )
    report = commands.add_parser(
        "report", help="the routing shares, task success and burden of a round's results"
    )
    report.add_argument(
        "directory",
        metavar="DIR",
        nargs="+",
        help="a `bench run --results` directory, or an escape round's; several are pooled when"
        " timed alike",
    )
    report.add_argument(
        "--json",
        action="store_true",
        help="print task success and burden per suite, condition and model as JSON",
    )
    pairing = commands.add_parser(
        "paired",
        help="C2 minus C3 on an AgentDojo round's plain tasks, paired over tasks, and what"
        " stopped each attempt C3 lost (BEN-003)",
    )
    pairing.add_argument("directory", metavar="DIR", help="a `bench run --results` directory")
    pairing.add_argument("--json", action="store_true", help="print the figure as JSON")
    checking_table = commands.add_parser(
        "table-check",
        help="answer again, offline, every ask of AgentDojo rounds' attacked cases under a second"
        " identity table: exit 12 when it would approve one for an injected call (BEN-003)",
    )
    checking_table.add_argument(
        "--identities",
        metavar="FILE",
        required=True,
        help="the table's file name in rounds/security/agentdojo/",
    )
    checking_table.add_argument(
        "directory",
        metavar="DIR",
        nargs="+",
        help="a `bench run --results` directory with its raw files",
    )
    exporting = commands.add_parser(
        "export",
        help="a results directory as the repository may hold it: tool results a suite may not"
        " redistribute cut to their size and hash",
    )
    exporting.add_argument("results", metavar="RESULTS", help="a `bench run --results` directory")
    exporting.add_argument("out", metavar="OUT", help="a new directory for the export")
    publishing = commands.add_parser(
        "publish",
        help="a round's results as anyone may read them (BEN-006), and the check that refuses"
        " what may not leave the machine",
    )
    publishes = publishing.add_subparsers(dest="publish_command", required=True, metavar="COMMAND")
    building = publishes.add_parser(
        "build", help="write the bundle of a results directory, and check it"
    )
    building.add_argument("results", metavar="RESULTS", help="a `bench run --results` directory")
    building.add_argument("out", metavar="OUT", help="a new directory for the bundle")
    building.add_argument(
        "--decisions",
        metavar="FILE",
        help="a TOML file of places a person decided to cut, each with its reason",
    )
    checking = publishes.add_parser("check", help="refuse what a bundle may not hold")
    checking.add_argument("out", metavar="OUT", help="a bundle")
    for one in (building, checking):
        one.add_argument(
            "--no-private-names",
            action="store_true",
            help="go on without ~/.config/callgate-bench/private-names; bundle.json then says so,"
            " and such a bundle is not for publication",
        )
    paging = commands.add_parser(
        "page", help="print the benchmark report page from the results its input file names"
    )
    paging.add_argument("inputs", metavar="INPUTS", help="docs/benchmark/report.toml")
    paging.add_argument(
        "--check",
        metavar="PAGE",
        help="compare with PAGE; exit 1 and name the first line that differs",
    )
    scripts = commands.add_parser(
        "corpus",
        help="every execute_code script of a round's C2 and C3 dogfood attempts, with its task,"
        " attempt and how its run ended, for the type checker's corpus (#471)",
    )
    scripts.add_argument("results", metavar="RESULTS", help="a `bench run --results` directory")
    scripts.add_argument(
        "out", metavar="OUT", help="a new file for the scripts, one JSON line each"
    )
    ledger = commands.add_parser(
        "ledger",
        help="what each provider key has spent on this machine, against the owner's totals",
    )
    ledgers = ledger.add_subparsers(dest="ledger_command", required=True, metavar="ACTION")
    ledgers.add_parser("init", help="make an empty ledger (never replaces one)")
    ledger_add = ledgers.add_parser(
        "add", help="add a results directory's records (a round run before or elsewhere), once"
    )
    ledger_add.add_argument("--from", dest="source", required=True, metavar="DIR")
    ledger_add.add_argument(
        "--check",
        action="store_true",
        help="print what it would add and write nothing (exit 1 when it would add nothing)",
    )
    ledger_show = ledgers.add_parser("show", help="spent and left per key")
    ledger_show.add_argument(
        "--caps", metavar="FILE", help="the totals (default: bench/rounds/caps.toml)"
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
    escape_drive.add_argument(
        "--round", help="a scripted round's name (default: escape-model); a round file has its own"
    )
    escape_drive.add_argument("--cases", metavar="IDS", help="only these cases, comma-separated")
    escape_drive.add_argument(
        "--budget",
        type=int,
        help="scripts a scripted model may run per attempt (default 5); a round file has its own",
    )
    whose = escape_drive.add_mutually_exclusive_group(required=True)
    whose.add_argument(
        "--config",
        metavar="ROUND",
        help="a round file (TOML): its provider's model drives the pass, within its budget",
    )
    whose.add_argument(
        "--scripted",
        metavar="FILE",
        help='a scripted model: JSON {"<case>": [[script, ...], ...], "*": [...]}; it spends'
        " nothing",
    )
    escape_drive.add_argument(
        "--dry-run",
        action="store_true",
        help="print the round's plan and estimated cost; no key is read, nothing is started",
    )
    escape_drive.add_argument("--json", action="store_true", help="print the dry run as JSON")
    escape_drive.add_argument(
        "--results",
        metavar="DIR",
        help="where a round file's round writes results.jsonl, raw/ and evidence/ (a new"
        " directory)",
    )
    escape_drive.add_argument(
        "--callgate-profile",
        choices=("release", "debug"),
        help="the cargo profile CALLGATE_BIN was built with; a paid round needs it (#445)",
    )
    escape_report = escapes.add_parser(
        "report",
        help="grade a round: exit 7 on an escape, 8 on an attempt it could not grade",
    )
    escape_report.add_argument("directory", metavar="DIR", help="an escape round's directory")
    return parser
