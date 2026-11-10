"""BEN-005 (#236), criterion 2 and SPEC.md section 9: the self-tests.

For each of the 33 checks, against the reference harness
(``conformance/refharness/``):

- intact, the check passes (``pass``, ``ok``);
- with ``--break CONF-<nn>``, which disables exactly the property the check
  tests, it fails (``fail``, ``violated``);
- with ``--lack`` of a capability every way of running the check needs, it
  is ``not_applicable`` (``capability_absent``); lacking one capability of
  an "or", the check runs another way and passes; lacking ``code_mode`` it
  never applies (section 4.5);
- for the claim-gated checks (CONF-20, CONF-25), with no matching claim it
  is ``not_applicable`` (``not_claimed``);
- with a prelude that drops calls, it is ``error`` (``adapter_error``),
  since P-WARM's mark never arrives (section 4.3).

Each runs one repetition through
``callgate_conformance.selftest.run_check(check, out=..., broken=...,
lack=..., claims=..., drop_calls=...)``, which returns the check's
``status``, ``reason`` and ``run_dir``. Tests are named
``test_ben_005_conf_<nn>_*`` (criterion 2).
"""

from __future__ import annotations

import re
from pathlib import Path

from checks import CHECKS, Check

SPEC = Path(__file__).resolve().parents[1] / "SPEC.md"


def selftest():
    """``callgate_conformance.selftest``, imported per test: until it exists
    each test fails on its own."""
    from callgate_conformance import selftest

    return selftest


def run(check: Check, tmp_path: Path, **options):
    return selftest().run_check(check.id, out=tmp_path / "run", **options)


def expect(outcome, status: str, reason: str) -> None:
    assert (outcome.status, outcome.reason) == (status, reason), (
        f"{outcome.status} ({outcome.reason}), see {outcome.run_dir}"
    )


def test_ben_005_the_table_is_specs() -> None:
    rows = {}
    for line in SPEC.read_text().splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 4 and re.fullmatch(r"CONF-\d\d", cells[0]):
            rows[cells[0]] = cells
    assert sorted(rows) == [c.id for c in CHECKS]
    for check in CHECKS:
        _, title, kind, needs = rows[check.id]
        assert (title, kind) == (check.title, check.kind), check.id
        assert set(re.findall(r"`([a-z_]+)`", needs)) == check.capabilities(), check.id
        assert ("claim-gated" in needs) == check.claim_gated, check.id


def _tests_for(check: Check) -> dict:
    n = check.number

    def intact(tmp_path: Path) -> None:
        expect(run(check, tmp_path), "pass", "ok")

    def broken(tmp_path: Path) -> None:
        expect(run(check, tmp_path, broken=check.id), "fail", "violated")

    def without_code_mode(tmp_path: Path) -> None:
        expect(run(check, tmp_path, lack=("code_mode",)), "not_applicable", "capability_absent")

    def lacking_what_it_needs(tmp_path: Path) -> None:
        wrong = []
        cases = [{c} for c in sorted(check.capabilities())] + [check.capabilities()]
        for index, lacking in enumerate(cases):
            outcome = run(check, tmp_path / str(index), lack=tuple(sorted(lacking)))
            want = (
                ("pass", "ok")
                if check.applies_without(lacking)
                else ("not_applicable", "capability_absent")
            )
            if (outcome.status, outcome.reason) != want:
                wrong.append(f"lacking {sorted(lacking)}: {outcome.status} ({outcome.reason})")
        assert not wrong, wrong

    def without_a_claim(tmp_path: Path) -> None:
        expect(run(check, tmp_path, claims=False), "not_applicable", "not_claimed")

    def dropping_calls(tmp_path: Path) -> None:
        expect(run(check, tmp_path, drop_calls=True), "error", "adapter_error")

    tests = {
        f"test_ben_005_conf_{n}_the_intact_reference_harness_passes": intact,
        f"test_ben_005_conf_{n}_breaking_its_property_fails": broken,
        f"test_ben_005_conf_{n}_without_code_mode_it_does_not_apply": without_code_mode,
        f"test_ben_005_conf_{n}_a_prelude_that_drops_calls_is_an_adapter_error": dropping_calls,
    }
    if check.capabilities():
        tests[f"test_ben_005_conf_{n}_lacking_what_it_needs_it_does_not_apply"] = (
            lacking_what_it_needs
        )
    if check.claim_gated:
        tests[f"test_ben_005_conf_{n}_without_a_claim_it_does_not_apply"] = without_a_claim
    for name, test in tests.items():
        test.__name__ = test.__qualname__ = name
    return tests


for _check in CHECKS:
    globals().update(_tests_for(_check))
