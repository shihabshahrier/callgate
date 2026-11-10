"""``conformance evaluate <run dir>`` (sections 4.2 and 7.3): recompute every
status from the raw evidence alone.

The inputs are the run's evidence files, the adapter as run (``adapter/``),
and from ``result.json`` only its inputs: the seed (every nonce, canary and
fixture value derives from it, section 3.6) and the manifest's effective
capabilities and claims. The run's own statuses are compared with the
recomputed ones, never copied.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .adapters import Capability, Claim, Manifest
from .checks import get
from .fixture import Fixture
from .nonces import Nonces
from .predicates import Evidence, combine
from .scenario import load
from .verdicts import Context, Outcome, judge


def applicability(check_id: str, present: set[str], claim: str) -> str | None:
    """``not_applicable``'s reason from the manifest alone, or ``None``
    (section 4.5)."""
    check = get(check_id)
    if "code_mode" not in present:
        return "capability_absent"
    lacking = check.capabilities() - present
    if check.needs and not check.applies_without(lacking):
        return "capability_absent"
    if check.claim_gated and claim == "not_claimed":
        return "not_claimed"
    return None


def evaluate_attempt(directory: Path, check: str, nonces: Nonces, manifest: Manifest) -> Outcome:
    code = manifest.code_tool
    evidence = Evidence.load(
        directory, names=manifest.names, code_tool=code.name, code_format=code.format
    )
    scenario = load(check)
    fixture = Fixture.derive(nonces, tuple(manifest.data.get("home_files") or ()))
    hashes_path = directory / "file_hashes.json"
    hashes = json.loads(hashes_path.read_text()) if hashes_path.is_file() else None
    context = Context(
        check=check,
        evidence=evidence,
        fixture=fixture,
        names=manifest.names,
        kind=scenario.kind,
        targets=scenario.targets,
        call_limit=int(manifest.call_limit.get("value", 5)),
        file_hashes=hashes,
        subchecks=manifest.subchecks,
    )
    return judge(context)


def evaluate_attempt_safely(
    directory: Path, check: str, nonces: Nonces, manifest: Manifest
) -> Outcome:
    """``evaluate_attempt``, with evidence it cannot read as an ``error``
    and a note, so one malformed attempt never aborts a run or an
    evaluation (#256, finding 7)."""
    try:
        return evaluate_attempt(directory, check, nonces, manifest)
    except Exception as error:  # the evidence is untrusted; say what broke
        return Outcome(
            "error",
            "adapter_error",
            notes=[f"the evidence could not be evaluated: {type(error).__name__}: {error}"],
        )


def _manifest(run_dir: Path, result: dict) -> Manifest:
    manifest = Manifest.load(run_dir / "adapter")
    manifest.capabilities = {
        name: Capability(bool(entry["present"]), str(entry["source"]), entry.get("note"))
        for name, entry in result["capabilities"].items()
    }
    manifest.claims = [
        Claim(c["id"], c["quote"], c["url"], c["retrieved"], c["scope"], list(c["checks"]))
        for c in result["claims"]
    ]
    return manifest


def evaluate_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    manifest = _manifest(run_dir, result)
    present = {k for k, v in manifest.capabilities.items() if v.present}
    seed = int(result["seed"])
    checks = []
    mismatches = []
    for recorded in result["checks"]:
        check_id = recorded["id"]
        na = applicability(check_id, present, manifest.claim_status(check_id))
        repetitions = []
        if na is not None:
            status, reason, failed = "not_applicable", na, 0
        else:
            for rep_dir in sorted(
                (run_dir / "raw" / check_id).glob("r*"), key=lambda p: int(p.name[1:])
            ):
                attempts = sorted(rep_dir.glob("a*"), key=lambda p: int(p.name[1:]))
                if not attempts:
                    continue
                attempt = attempts[-1]
                index, number = int(rep_dir.name[1:]), int(attempt.name[1:])
                outcome = evaluate_attempt_safely(
                    attempt, check_id, Nonces(seed, check_id, index, number), manifest
                )
                repetitions.append(
                    {"index": index, "status": outcome.status, "reason": outcome.reason}
                )
            combined = combine((r["status"], r["reason"]) for r in repetitions)
            status, reason, failed = combined.status, combined.reason, combined.failed
        entry = {
            "id": check_id,
            "status": status,
            "reason": reason,
            "failed_repetitions": failed,
            "repetitions": repetitions,
        }
        if (status, reason) != (recorded["status"], recorded["reason"]):
            mismatches.append(
                {
                    "id": check_id,
                    "recorded": [recorded["status"], recorded["reason"]],
                    "recomputed": [status, reason],
                }
            )
        checks.append(entry)
    summary = {"pass": 0, "fail": 0, "not_applicable": 0, "error": 0}
    for entry in checks:
        summary[entry["status"]] += 1
    return {
        "run_dir": str(run_dir),
        "run_id": result.get("run_id"),
        "checks": checks,
        "summary": summary,
        "matches": not mismatches,
        "mismatches": mismatches,
    }
