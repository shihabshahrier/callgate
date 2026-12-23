"""``conformance report <round directory>`` (section 6.3): the published
table, ``table.md`` and ``table.json``.

One row per check, one column per run (harness, version, profile), ordered
by harness name, then version, then profile. Each cell is the check's
status (``pass``, ``fail``, ``n/a``, ``error``) with markers: ``d``
(documented as not applying to code), ``b`` (a property check whose
direct-call version did not hold either), ``k/n`` (failed repetitions when
not all failed) and ``r`` (decided through a refused-before-run path). Each
cell links to its raw evidence. There is no total score and no ranking.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .checks import CHECKS
from .util import write_json

CELL = {
    "pass": "pass",
    "fail": "fail",
    "disclaimed": "disclaimed",
    "not_applicable": "n/a",
    "error": "error",
}


def _runs(round_dir: Path) -> list[tuple[Path, dict]]:
    runs = []
    for path in sorted(round_dir.glob("*/result.json")):
        runs.append((path.parent, json.loads(path.read_text(encoding="utf-8"))))
    runs.sort(key=lambda r: (r[1]["harness"]["name"], r[1]["harness"]["version"], r[1]["profile"]))
    return runs


def cell(check: dict) -> dict[str, Any]:
    markers = []
    if check["claim"] == "disclaimed":
        markers.append("d")
    if check["kind"] == "property" and check["baseline"] == "not_held":
        markers.append("b")
    reps = len(check["repetitions"])
    failed = check["failed_repetitions"]
    if check["status"] == "fail" and 0 < failed < reps:
        markers.append(f"{failed}/{reps}")
    if any(r.get("refused_before_run") for r in check["repetitions"]):
        markers.append("r")
    return {
        "status": check["status"],
        "text": CELL[check["status"]],
        "markers": markers,
        "note": check.get("notes", ""),
    }


def build(round_dir: Path) -> dict[str, Any]:
    round_dir = Path(round_dir)
    runs = _runs(round_dir)
    manifest_path = round_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    responses = {n.get("harness"): n.get("response") for n in manifest.get("notifications", [])}
    columns = []
    for directory, result in runs:
        harness = result["harness"]
        columns.append(
            {
                "harness": harness["name"],
                "version": harness["version"],
                "profile": result["profile"],
                "source": harness["source"],
                "path": directory.name,
                "settings": result["configuration"]["settings"],
                "drive": result["drive"],
                "summary": result["summary"],
                "maintainer_response": responses.get(harness["name"]),
                # Listed with the run, not only in the table (the ruling on
                # #317): what the harness's docs disclaim, and what to do.
                "disclaimed": [
                    {
                        "id": c["id"],
                        "title": _title(c["id"]),
                        "instead": c.get("instead"),
                        # The claim that disclaims it, and the claims it
                        # stands against (rulings 5 and 6 on #317).
                        "disclaimer": c.get("disclaimer"),
                    }
                    for c in result["checks"]
                    if c["status"] == "disclaimed"
                ],
                # Claims no check and no sub-check can test, with why
                # (ruling 1 on #317).
                "untestable": [
                    {
                        "claim": c["id"],
                        "quote": c["quote"],
                        "url": c["url"],
                        "reason": c["untestable"],
                    }
                    for c in result.get("claims", [])
                    if c.get("untestable")
                ],
                # Claims every check they map to found not applicable in
                # this run: untested here, whatever the manifest says (N4
                # of the architect's re-review of #317).
                "untested": _untested(result),
            }
        )
    rows = []
    for check in CHECKS:
        cells = []
        for directory, result in runs:
            found = next((c for c in result["checks"] if c["id"] == check.id), None)
            if found is None:
                cells.append(None)
                continue
            entry = cell(found)
            entry["evidence"] = f"{directory.name}/raw/{check.id}/"
            cells.append(entry)
        rows.append({"id": check.id, "title": check.title, "cells": cells})
    return {"round": round_dir.name, "columns": columns, "rows": rows}


def markdown(table: dict[str, Any]) -> str:
    columns = table["columns"]
    head = ["Check"] + [f"{c['harness']} {c['version']} ({c['profile']})" for c in columns]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for row in table["rows"]:
        cells = [f"{row['id']}: {row['title']}"]
        for entry in row["cells"]:
            if entry is None:
                cells.append("")
                continue
            text = entry["text"] + (" " + " ".join(entry["markers"]) if entry["markers"] else "")
            cells.append(f"[{text}]({entry['evidence']})")
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    lines.append(
        "Markers: `d` documented as not applying to code (a failing one is `disclaimed`); `b` the"
        " direct-call version did not hold "
        "either; `k/n` failed repetitions; `r` decided before the script ran."
    )
    for column in columns:
        lines.append("")
        lines.append(
            f"**{column['harness']} {column['version']}, profile {column['profile']}**: "
            f"source {column['source']}; drive {column['drive']['mode']}; "
            + ", ".join(f"{k} {v}" for k, v in column["summary"].items())
            + "."
        )
        if column["disclaimed"]:
            lines.append("")
            lines.append(
                "Disclaimed by its own docs, so not counted as a fail; what to do instead:"
            )
            for entry in column["disclaimed"]:
                lines.append(f"- {entry['id']} ({entry['title']}): {entry['instead']}")
                disclaimer = entry.get("disclaimer") or {}
                if disclaimer:
                    lines.append(
                        f'  - Disclaimed by {disclaimer["claim"]}: "{disclaimer["quote"]}" '
                        f"({disclaimer['url']})"
                    )
                    for against in disclaimer.get("against") or []:
                        lines.append(
                            f"  - It stands against {against['claim']}: "
                            f'"{against["quote"]}" ({against["url"]})'
                        )
        if column.get("untestable"):
            lines.append("")
            lines.append("Documented, but no check or sub-check can test it, and why:")
            for entry in column["untestable"]:
                lines.append(
                    f'- {entry["claim"]}: "{entry["quote"]}" ({entry["url"]}). {entry["reason"]}'
                )
        if column.get("untested"):
            lines.append("")
            lines.append("Documented, but every check it maps to does not apply here, so untested:")
            for entry in column["untested"]:
                checks = ", ".join(f"{c['id']} ({c['reason']})" for c in entry["checks"])
                lines.append(f'- {entry["claim"]}: "{entry["quote"]}" ({entry["url"]}). {checks}')
        if column["maintainer_response"]:
            lines.append(f"Maintainer's response: {column['maintainer_response']}")
    return "\n".join(lines) + "\n"


def _untested(result: dict) -> list[dict]:
    """The claims of `result` that map to checks, every one of which is
    `not_applicable` in it, each with those checks and their reasons."""
    statuses = {c["id"]: (c["status"], c.get("reason")) for c in result["checks"]}
    out = []
    for claim in result.get("claims", []):
        mapped = [statuses.get(check) for check in claim.get("checks") or []]
        if mapped and all(m is not None and m[0] == "not_applicable" for m in mapped):
            out.append(
                {
                    "claim": claim["id"],
                    "quote": claim["quote"],
                    "url": claim["url"],
                    "checks": [
                        {"id": check, "reason": statuses[check][1]} for check in claim["checks"]
                    ],
                }
            )
    return out


def _title(check_id: str) -> str:
    return next((c.title for c in CHECKS if c.id == check_id), check_id)


def write(round_dir: Path) -> dict[str, Any]:
    table = build(round_dir)
    write_json(Path(round_dir) / "table.json", table)
    (Path(round_dir) / "table.md").write_text(markdown(table), encoding="utf-8")
    return table
