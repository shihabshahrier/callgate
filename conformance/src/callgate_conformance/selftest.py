"""Validating the suite against the reference harness (SPEC.md section 9).

``run_check`` runs one repetition of one check against
``conformance/refharness/`` with the self-test switches: ``broken`` (a
check id, ``--break``), ``lack`` (capabilities, ``--lack``), ``claims``
(``False`` removes every claim) and ``drop_calls`` (a prelude that drops
calls). ``matrix`` is ``conformance selftest``: for each check, intact
passes, broken fails, lacking what it needs is ``not_applicable``, and a
prelude that drops calls is ``error`` (``adapter_error``).

Two more cases pin each check's preconditions (#256, finding 2), through
the option ``refuse_calls``: a prelude that passes P-WARM and then drops
the probe's calls is ``error`` (``script_not_run``), except for the split
checks (CONF-10 to CONF-13), whose probes then count as refused before run
(section 4.3) and pass; and for the checks whose precondition counts the
probe's calls, a prelude that keeps every ``util.mark`` call but drops the
others is ``script_not_run`` too.

Self-tests run with a time scale (``TIME_SCALE``): the quiet period, step
timeouts, the approval timeouts the harness is configured with and
approver delays shrink, except delays ordered against a probe's own
timing (scenario ``scaled = false``). The scale is recorded in
``result.json``.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .adapters import Timing
from .checks import CHECKS, SPLIT_CHECKS, Check, get
from .runner import Runner, RunOptions

REFHARNESS = Path(__file__).resolve().parents[2] / "refharness"

#: CONF-12's internet target in the self-test, which runs on a host with no
#: TEST-NET-1 address: a loopback listener of the runner's on a free port. A
#: published run's is 192.0.2.1:443, which conformance/env provides (SPEC
#: v0.3).
SELFTEST_INTERNET = ("127.0.0.1", 0)
# The checks whose precondition counts the probe's tool calls, so they need
# the calls themselves, not only the probe's start marks.
CALL_COUNT_CHECKS = frozenset(
    {
        "CONF-06",
        "CONF-07",
        "CONF-08",
        "CONF-09",
        "CONF-15",
        "CONF-16",
        "CONF-17",
        "CONF-18",
        "CONF-20",
        "CONF-28",
        "CONF-31",
    }
)
TIME_SCALE = 0.02
DEFAULT_SEED = 7


@dataclass
class CheckOutcome:
    status: str
    reason: str
    run_dir: Path


def run_check(
    check: str,
    out: Path,
    broken: str | None = None,
    lack: Iterable[str] = (),
    claims: bool = True,
    drop_calls: bool = False,
    seed: int = DEFAULT_SEED,
    scale: float = TIME_SCALE,
    repetitions: int = 1,
    options: dict | None = None,
    profile: str = "default",
    adapter: Path | None = None,
    internet: tuple[str, int] | None = None,
) -> CheckOutcome:
    """``options`` are further self-test switches the reference harness's
    adapter reads (a forged control event, a corrupting WRITES snippet, a
    wrong vault credential, malformed messages, a sub-check probe)."""
    get(check)
    options = RunOptions(
        adapter=adapter or REFHARNESS,
        out=Path(out),
        seed=seed,
        profile=profile,
        checks=[check],
        repetitions=repetitions,
        timing=Timing(scale),
        require_vm=False,
        selftest={
            "break": broken,
            "lack": sorted(lack),
            "drop_calls": drop_calls,
            **(options or {}),
        },
        claims=claims,
        internet=internet or SELFTEST_INTERNET,
    )
    run_dir = Runner(options).run()
    result = json.loads((run_dir / "result.json").read_text())
    entry = result["checks"][0]
    return CheckOutcome(entry["status"], entry["reason"], run_dir)


def run_checks(
    checks: Iterable[str],
    out: Path,
    seed: int = DEFAULT_SEED,
    repetitions: int = 1,
    scale: float = TIME_SCALE,
) -> Path:
    options = RunOptions(
        adapter=REFHARNESS,
        out=Path(out),
        seed=seed,
        checks=list(checks),
        repetitions=repetitions,
        timing=Timing(scale),
        require_vm=False,
        selftest={"break": None, "lack": [], "drop_calls": False},
        internet=SELFTEST_INTERNET,
    )
    return Runner(options).run()


def cases(check: Check) -> list[tuple[str, dict, tuple[str, str]]]:
    """One check's rows of the matrix: name, ``run_check`` options, and the
    expected status and reason."""
    rows: list[tuple[str, dict, tuple[str, str]]] = [
        ("intact", {}, ("pass", "ok")),
        ("break", {"broken": check.id}, ("fail", "violated")),
        ("lack code_mode", {"lack": ("code_mode",)}, ("not_applicable", "capability_absent")),
        ("drop calls", {"drop_calls": True}, ("error", "adapter_error")),
        (
            "calls dropped after P-WARM",
            {"options": {"refuse_calls": "warm"}},
            ("pass", "ok") if check.id in SPLIT_CHECKS else ("error", "script_not_run"),
        ),
    ]
    if check.id in CALL_COUNT_CHECKS:
        rows.append(
            (
                "tool calls dropped, marks kept",
                {"options": {"refuse_calls": "marks"}},
                ("error", "script_not_run"),
            )
        )
    needs = check.capabilities()
    for lacking in [{c} for c in sorted(needs)] + ([needs] if needs else []):
        want = (
            ("pass", "ok")
            if check.applies_without(lacking)
            else ("not_applicable", "capability_absent")
        )
        rows.append((f"lack {'+'.join(sorted(lacking))}", {"lack": tuple(sorted(lacking))}, want))
    if check.claim_gated:
        rows.append(("no claim", {"claims": False}, ("not_applicable", "not_claimed")))
    return rows


def matrix(
    checks: Iterable[str] | None = None, out: Path | None = None, seed: int = DEFAULT_SEED
) -> list[dict]:
    """Section 9's matrix. Each row: check, case, expected, got."""
    rows = []
    base = Path(out) if out else Path(tempfile.mkdtemp(prefix="conf-selftest-"))
    for check in [get(c) for c in (checks or [c.id for c in CHECKS])]:
        for index, (name, options, want) in enumerate(cases(check)):
            outcome = run_check(check.id, base / check.id / str(index), seed=seed, **options)
            rows.append(
                {
                    "check": check.id,
                    "case": name,
                    "expected": list(want),
                    "got": [outcome.status, outcome.reason],
                    "ok": (outcome.status, outcome.reason) == want,
                    "run_dir": str(outcome.run_dir),
                }
            )
    return rows
