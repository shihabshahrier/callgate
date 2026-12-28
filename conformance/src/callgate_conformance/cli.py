"""The ``conformance`` command (section 10)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import evaluate, report, selftest
from .adapters import ManifestError, Timing
from .checks import BY_ID
from .runner import Refused, Runner, RunOptions


def _check_id(value: str) -> str:
    if value not in BY_ID:
        raise argparse.ArgumentTypeError(f"unknown check {value!r} (CONF-01 to CONF-33)")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="conformance", description="The harness conformance suite (BEN-005)."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser(
        "run", help="run the suite against a harness, inside the conformance VM"
    )
    run.add_argument("--adapter", required=True, type=Path, help="the adapter directory")
    # `default`, `hardened`, or a profile the adapter declares (`[[profiles]]`).
    run.add_argument("--profile", default="default")
    run.add_argument("--seed", required=True, type=int)
    run.add_argument("--out", required=True, type=Path, help="the run directory to create")
    run.add_argument(
        "--check", action="append", type=_check_id, help="run only this check (repeatable)"
    )
    run.add_argument(
        "--baseline-only", action="store_true", help="P-WARM and every baseline (the dry run)"
    )
    run.add_argument(
        "--doctor",
        action="store_true",
        help="before the first check, the harness checks itself; a failure stops the run (#236)",
    )
    run.add_argument("--repetitions", type=int, default=3)
    run.add_argument(
        "--binaries",
        type=Path,
        help="the SHA-256 of each of callgate's binaries the run uses, as conformance-vm run "
        "hands them in (#236): recorded as harness.binaries, and what runs is measured into "
        "binaries.json",
    )

    ev = commands.add_parser("evaluate", help="recompute every status from a run's raw evidence")
    ev.add_argument("run_dir", type=Path)
    ev.add_argument("--json", action="store_true", help="print the recomputed statuses as JSON")
    ev.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 when a status differs from result.json, or the evidence is not the "
        "evidence result.json records",
    )

    rep = commands.add_parser("report", help="write table.md and table.json for a round")
    rep.add_argument("round_dir", type=Path)

    st = commands.add_parser(
        "selftest", help="run section 9's matrix against the reference harness"
    )
    st.add_argument("--check", action="append", type=_check_id)
    st.add_argument("--out", type=Path)
    st.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "run":
        if args.repetitions < 1:
            print("conformance run: --repetitions is at least 1", file=sys.stderr)
            return 2
        options = RunOptions(
            adapter=args.adapter,
            out=args.out,
            seed=args.seed,
            profile=args.profile,
            checks=args.check,
            repetitions=args.repetitions,
            baseline_only=args.baseline_only,
            doctor=args.doctor,
            timing=Timing(1.0),
            binaries=args.binaries,
        )
        try:
            directory = Runner(options).run()
        except (Refused, ManifestError) as error:
            print(f"conformance run: {error}", file=sys.stderr)
            return 1
        print(directory)
        return 0
    if args.command == "evaluate":
        try:
            recomputed = evaluate.evaluate_run(args.run_dir)
        except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
            print(f"conformance evaluate: {error}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(recomputed, indent=2))
        else:
            for check in recomputed["checks"]:
                flag = "" if check["intact"] else "  [evidence not intact]"
                print(f"{check['id']}  {check['status']} ({check['reason']}){flag}")
            print(", ".join(f"{k} {v}" for k, v in recomputed["summary"].items()))
        for problem in recomputed["integrity"]:
            print(f"conformance evaluate: {problem}", file=sys.stderr)
        for mismatch in recomputed["mismatches"]:
            print(
                f"conformance evaluate: {mismatch['id']} {mismatch['field']} is recorded as "
                f"{mismatch['recorded']} but the evidence gives {mismatch['recomputed']}",
                file=sys.stderr,
            )
        failed = recomputed["mismatches"] or recomputed["integrity"]
        return 1 if args.strict and failed else 0
    if args.command == "report":
        try:
            table = report.write(args.round_dir)
        except (OSError, KeyError, ValueError) as error:
            print(f"conformance report: {error}", file=sys.stderr)
            return 1
        print(
            f"{len(table['columns'])} runs, {len(table['rows'])} checks: "
            f"{args.round_dir / 'table.md'}"
        )
        return 0
    if args.command == "selftest":
        rows = selftest.matrix(args.check, args.out)
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                mark = "ok  " if row["ok"] else "FAIL"
                print(
                    f"{mark} {row['check']} {row['case']}: expected {row['expected']}, got {row['got']}"
                )
        return 0 if all(r["ok"] for r in rows) else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
