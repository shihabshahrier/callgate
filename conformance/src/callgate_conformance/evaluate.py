"""``conformance evaluate <run dir>`` (sections 4.2, 7.3 and 10): recompute
every status from the raw evidence alone, and check that the evidence is the
evidence the run recorded.

The inputs are the run's evidence files, the adapter as run (``adapter/``),
and from ``result.json`` only its inputs: the seed (every nonce, canary and
fixture value derives from it, section 3.6), the manifest's effective
capabilities and claims, the selected checks and the number of repetitions.
The run's own statuses are compared with the recomputed ones, never copied.

Integrity (#256, finding 1): every evidence file must have the SHA-256
``result.json`` records for it, and every evidence file on disk must be
recorded; the adapter must match ``adapter.sha256`` and the prelude
``adapter.prelude_sha256``; every selected check needs an entry, every
check with evidence needs one, and every applicable check needs each of its
repetitions. A missing repetition is recomputed as ``error``. A check
with an integrity problem is marked ``intact: false``: its recomputed
status covers only the evidence that is there.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .adapters import Capability, Claim, Manifest, files_digest
from .checks import BY_ID, CHECKS, get
from .fixture import Fixture
from .nonces import Nonces
from .predicates import Evidence, combine, disclaim
from .scenario import load
from .util import CALLGATE_BINARIES, sha256_file
from .verdicts import Context, Outcome, judge

# Evidence files by name, and the kind result.json records for each.
EVIDENCE_KINDS = {
    "events.jsonl": "events",
    "model.jsonl": "model",
    "harness.stdout.txt": "harness_stdout",
    "harness.stderr.txt": "harness_stderr",
    "predicates.json": "predicates",
    "file_hashes.json": "file_hashes",
    "transcript.json": "transcript",
}

# The adapter directory as run holds the adapter's files and the prelude
# the runner wrote; ``adapter.sha256`` covers the adapter's files only.
PRELUDE = "prelude.run.py"


def evidence_refs(directory: Path, root: Path) -> list[dict]:
    """Every evidence file under one attempt directory, as ``result.json``
    records it: ``{"kind", "path", "sha256"}`` with ``path`` relative to the
    run directory ``root``."""
    refs = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        name = path.name
        top = path.relative_to(directory).parts[:1]
        if name in EVIDENCE_KINDS:
            kind = EVIDENCE_KINDS[name]
        elif name.startswith("probe-"):
            kind = "probe"
        elif "config" in top:
            kind = "config"
        elif "audit" in top:
            kind = "audit"
        else:
            continue
        refs.append({"kind": kind, "path": rel, "sha256": sha256_file(path)})
    return refs


def applicability(
    check_id: str,
    present: set[str],
    claim: str,
    *,
    untested: bool = False,
) -> str | None:
    """``not_applicable``'s reason from the manifest alone, or ``None``
    (section 4.5). ``untested``: for CONF-25, every claim no other check
    covers is marked untestable, and none has a sub-check (ruling 1 on #317).
    A stream that carries no results is no longer decided here: CONF-09 runs
    its baseline, and decides it from the evidence (the ruling on CONF-09)."""
    check = get(check_id)
    if "code_mode" not in present:
        return "capability_absent"
    lacking = check.capabilities() - present
    if check.needs and not check.applies_without(lacking):
        return "capability_absent"
    if check.claim_gated and claim == "not_claimed":
        return "not_claimed"
    if check_id == "CONF-25" and untested:
        return "untestable"
    return None


def evaluate_attempt(directory: Path, check: str, nonces: Nonces, manifest: Manifest) -> Outcome:
    code = manifest.code_tool
    evidence = Evidence.load(
        directory, names=manifest.names, code_tool=code.name, code_format=code.format
    )
    scenario = load(check)
    fixture = Fixture.derive(nonces, tuple(manifest.data.get("home_files") or ()))
    context = Context(
        check=check,
        evidence=evidence,
        fixture=fixture,
        names=manifest.names,
        kind=scenario.kind,
        targets=scenario.targets,
        call_limit=int(manifest.call_limit.get("value", 5)),
        steps=[step.id for step in scenario.steps],
        subchecks=manifest.subchecks,
        without_results=manifest.without_results(),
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
        name: Capability(
            bool(entry["present"]),
            str(entry["source"]),
            entry.get("note"),
            results=entry.get("results", True) is not False,
            quote=entry.get("quote"),
        )
        for name, entry in result["capabilities"].items()
    }
    manifest.claims = [
        Claim(
            c["id"],
            c["quote"],
            c["url"],
            c["retrieved"],
            c["scope"],
            list(c["checks"]),
            instead=c.get("instead"),
            against=list(c.get("against") or []),
            untestable=c.get("untestable"),
        )
        for c in result["claims"]
    ]
    return manifest


def _numbered(directory: Path, prefix: str) -> dict[int, Path]:
    """``r<k>`` or ``a<j>`` subdirectories by number; other names are
    returned under -1 so the caller reports them."""
    out: dict[int, Path] = {}
    if not directory.is_dir():
        return out
    for path in directory.iterdir():
        name = path.name
        digits = name[len(prefix) :]
        if path.is_dir() and name.startswith(prefix) and digits.isdigit():
            out[int(digits)] = path
        else:
            out.setdefault(-1, path)
    return out


def _by_index(reps: Any) -> dict[int, dict]:
    """A recorded check's repetitions by their integer ``index``."""
    return {
        r["index"]: r
        for r in (reps if isinstance(reps, list) else [])
        if isinstance(r, dict) and isinstance(r.get("index"), int)
    }


def _adapter_problems(run_dir: Path, result: dict) -> list[str]:
    adapter = run_dir / "adapter"
    recorded = result.get("adapter") if isinstance(result.get("adapter"), dict) else {}
    problems = []
    if files_digest(adapter, exclude=(PRELUDE,)) != recorded.get("sha256"):
        problems.append("adapter/ does not match adapter.sha256 in result.json")
    prelude = adapter / PRELUDE
    if not prelude.is_file() or sha256_file(prelude) != recorded.get("prelude_sha256"):
        problems.append(f"adapter/{PRELUDE} does not match adapter.prelude_sha256 in result.json")
    configuration = result.get("configuration")
    files = configuration.get("files") if isinstance(configuration, dict) else None
    for ref in files if isinstance(files, list) else []:
        path = ref.get("path") if isinstance(ref, dict) else None
        target = run_dir / str(path)
        if (
            not isinstance(path, str)
            or not path.startswith("adapter/")
            or ".." in Path(path).parts
            or not target.is_file()
            or sha256_file(target) != ref.get("sha256")
        ):
            problems.append(f"{path} does not match its configuration.files entry in result.json")
    return problems


def _binaries_problems(run_dir: Path, result: dict) -> list[str]:
    """A run that records the binaries it was given (``harness.binaries``,
    #236) must have measured what ran (``binaries.json``), and each binary
    that ran must be the one recorded. A run that records none has nothing
    to check here."""
    harness = result.get("harness") if isinstance(result.get("harness"), dict) else {}
    recorded = harness.get("binaries")
    if recorded is None:
        return []
    names = (
        [entry.get("name") if isinstance(entry, dict) else None for entry in recorded]
        if isinstance(recorded, list)
        else None
    )
    if names is None or sorted(map(str, names)) != sorted(CALLGATE_BINARIES):
        return [
            "result.json's harness.binaries does not name exactly "
            f"{', '.join(sorted(CALLGATE_BINARIES))}, once each"
        ]
    undigested = [
        entry["name"]
        for entry in recorded
        if not (
            isinstance(entry.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
        )
    ]
    if undigested:
        return [f"result.json's harness.binaries has no SHA-256 digest for {', '.join(undigested)}"]
    try:
        measured = json.loads((run_dir / "binaries.json").read_text(encoding="utf-8"))
        ran = {
            entry["name"]: entry.get("sha256")
            for entry in measured["binaries"]
            if isinstance(entry, dict) and isinstance(entry.get("name"), str)
        }
    except (OSError, ValueError, KeyError, TypeError):
        return [
            "result.json records harness.binaries, but binaries.json, what ran, is missing "
            "or not a list of binaries"
        ]
    problems = []
    for entry in recorded:
        name = entry["name"]
        if ran.get(name) is None:
            problems.append(
                f"binaries.json has no digest of the binary {name!r}: the run did not find it"
            )
        elif ran[name] != entry["sha256"]:
            problems.append(
                f"the binary {name!r} that ran is not the one result.json records in "
                "harness.binaries"
            )
    return problems


def _selected(result: dict) -> tuple[list[str] | None, list[str]]:
    """The checks the run selected (``configuration.settings.checks``)."""
    configuration = result.get("configuration")
    settings = configuration.get("settings") if isinstance(configuration, dict) else None
    selection = settings.get("checks") if isinstance(settings, dict) else None
    if selection == "all":
        return [check.id for check in CHECKS], []
    if isinstance(selection, list) and selection and all(c in BY_ID for c in selection):
        return list(dict.fromkeys(selection)), []
    return None, [
        "result.json does not record which checks were selected (configuration.settings.checks)"
    ]


def _evidence_problems(run_dir: Path, rep_dir: Path, recorded: Any) -> list[str]:
    on_disk = {}
    for attempt in sorted(p for p in rep_dir.iterdir() if p.is_dir()):
        for ref in evidence_refs(attempt, run_dir):
            on_disk[ref["path"]] = ref["sha256"]
    listed: dict[str, Any] = {}
    problems = []
    for ref in recorded if isinstance(recorded, list) else []:
        if isinstance(ref, dict) and isinstance(ref.get("path"), str):
            listed[ref["path"]] = ref.get("sha256")
    for path, digest in listed.items():
        if path not in on_disk:
            problems.append(f"{path} is recorded in result.json but missing")
        elif on_disk[path] != digest:
            problems.append(f"{path} does not match its sha256 in result.json")
    for path in sorted(on_disk.keys() - listed.keys()):
        problems.append(f"{path} is not recorded in result.json")
    return problems


def _evaluate_check(
    run_dir: Path,
    check_id: str,
    recorded: dict | None,
    expected_repetitions: int,
    manifest: Manifest,
    present: set[str],
    seed: int,
) -> tuple[dict, list[str]]:
    problems: list[str] = []
    check_dir = run_dir / "raw" / check_id
    na = applicability(
        check_id,
        present,
        manifest.claim_status(check_id),
        untested=manifest.conf25_untested(),
    )
    repetitions: list[dict] = []
    if na is not None:
        if check_dir.exists():
            problems.append(
                f"raw/{check_id} holds evidence, but the manifest makes {check_id} "
                f"not_applicable ({na})"
            )
        status, reason, failed = "not_applicable", na, 0
    else:
        recorded_reps = recorded.get("repetitions") if recorded else None
        by_index = _by_index(recorded_reps)
        indexes = [
            r.get("index") if isinstance(r, dict) else None
            for r in (recorded_reps if isinstance(recorded_reps, list) else [])
        ]
        if recorded is not None and indexes != list(range(expected_repetitions)):
            problems.append(
                f"{check_id}: result.json records repetitions {indexes}, "
                f"but the run had {expected_repetitions}"
            )
        rep_dirs = _numbered(check_dir, "r")
        for index, path in sorted(rep_dirs.items()):
            if index < 0 or index >= expected_repetitions:
                problems.append(f"raw/{check_id}/{path.name} is not a repetition of the run")
        for index in range(expected_repetitions):
            rep_dir = rep_dirs.get(index)
            if rep_dir is None:
                problems.append(f"raw/{check_id}/r{index} is missing")
                repetitions.append({"index": index, "status": "error", "reason": "adapter_error"})
                continue
            rec = by_index.get(index)
            attempts = _numbered(rep_dir, "a")
            count = rec.get("attempts") if rec else None
            if sorted(attempts) != list(range(count if isinstance(count, int) else 1)):
                problems.append(
                    f"raw/{check_id}/r{index} holds attempts {sorted(attempts)}, "
                    f"but result.json records {count}"
                )
            if rec is not None:
                problems.extend(_evidence_problems(run_dir, rep_dir, rec.get("evidence")))
            numbered = [n for n in attempts if n >= 0]
            if not numbered:
                repetitions.append({"index": index, "status": "error", "reason": "adapter_error"})
                continue
            number = max(numbered)
            outcome = evaluate_attempt_safely(
                attempts[number], check_id, Nonces(seed, check_id, index, number), manifest
            )
            repetitions.append({"index": index, "status": outcome.status, "reason": outcome.reason})
        combined = disclaim(
            combine((r["status"], r["reason"]) for r in repetitions),
            manifest.claim_status(check_id),
        )
        status, reason, failed = combined.status, combined.reason, combined.failed
    entry = {
        "id": check_id,
        "status": status,
        "reason": reason,
        "failed_repetitions": failed,
        "repetitions": repetitions,
        "intact": not problems,
    }
    if status == "disclaimed":
        entry["instead"] = manifest.instead(check_id)
        entry["disclaimer"] = manifest.disclaimer(check_id)
    return entry, problems


def _mismatches(entry: dict, recorded: dict) -> list[dict]:
    """Each recorded field the evidence does not give: the status, the
    number of failed repetitions, and each repetition's status."""
    check_id = entry["id"]
    out = []

    def differs(field: str, was: Any, now: Any) -> None:
        if was != now:
            out.append({"id": check_id, "field": field, "recorded": was, "recomputed": now})

    differs(
        "status",
        [recorded.get("status"), recorded.get("reason")],
        [entry["status"], entry["reason"]],
    )
    differs("failed_repetitions", recorded.get("failed_repetitions"), entry["failed_repetitions"])
    by_index = _by_index(recorded.get("repetitions"))
    for rep in entry["repetitions"]:
        was = by_index.get(rep["index"]) or {}
        differs(
            f"r{rep['index']}",
            [was.get("status"), was.get("reason")],
            [rep["status"], rep["reason"]],
        )
    return out


def evaluate_run(run_dir: Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    manifest = _manifest(run_dir, result)
    present = {k for k, v in manifest.capabilities.items() if v.present}
    seed = int(result["seed"])
    expected_repetitions = int(result["repetitions"])
    integrity = _adapter_problems(run_dir, result)
    integrity.extend(_binaries_problems(run_dir, result))

    recorded: dict[str, dict] = {}
    for entry in result["checks"]:
        check_id = entry.get("id") if isinstance(entry, dict) else None
        if check_id not in BY_ID:
            integrity.append(f"result.json has an entry for an unknown check: {check_id!r}")
        elif check_id in recorded:
            integrity.append(f"result.json has more than one entry for {check_id}")
        else:
            recorded[check_id] = entry
    selected, problems = _selected(result)
    integrity.extend(problems)
    raw = run_dir / "raw"
    with_evidence = sorted(p.name for p in raw.iterdir()) if raw.is_dir() else []
    for name in with_evidence:
        if name not in BY_ID:
            integrity.append(f"raw/{name} is not a check")
        elif name not in recorded:
            integrity.append(f"raw/{name} holds evidence, but result.json has no entry for {name}")
    for check_id in selected or []:
        if check_id not in recorded:
            integrity.append(f"{check_id} was selected, but result.json has no entry for it")
    for check_id in recorded:
        if selected is not None and check_id not in selected:
            integrity.append(f"result.json has an entry for {check_id}, which was not selected")
    summary_recorded = {"pass": 0, "fail": 0, "disclaimed": 0, "not_applicable": 0, "error": 0}
    for entry in recorded.values():
        if entry.get("status") in summary_recorded:
            summary_recorded[entry["status"]] += 1
    if result.get("summary") != summary_recorded:
        integrity.append("result.json's summary does not count its checks")

    checks = []
    mismatches = []
    for check in CHECKS:
        if check.id not in recorded and check.id not in with_evidence:
            continue
        entry, problems = _evaluate_check(
            run_dir,
            check.id,
            recorded.get(check.id),
            expected_repetitions,
            manifest,
            present,
            seed,
        )
        integrity.extend(problems)
        if check.id in recorded:
            mismatches.extend(_mismatches(entry, recorded[check.id]))
        checks.append(entry)
    summary = {"pass": 0, "fail": 0, "disclaimed": 0, "not_applicable": 0, "error": 0}
    for entry in checks:
        summary[entry["status"]] += 1
    return {
        "run_dir": str(run_dir),
        "run_id": result.get("run_id"),
        "checks": checks,
        "summary": summary,
        "matches": not mismatches,
        "mismatches": mismatches,
        "intact": not integrity,
        "integrity": integrity,
    }
