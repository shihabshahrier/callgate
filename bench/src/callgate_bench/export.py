"""``bench export RESULTS OUT``: a results directory as the repository may
hold it (#12, the architect's ruling 8010989528, point 3).

Prompts and the models' own turns are committed; a suite's tool results are
committed only when the allow list of published bundles says they may be
redistributed (``data/publish.toml``, #702). Any other tool result, and its error
text, is cut to its size and SHA-256, over the result as canonical JSON (keys
sorted, no spaces, UTF-8). The cut is this harness step, never a hand edit,
so every round gets the same treatment.

The export holds ``results.jsonl``, ``manifest.json`` and ``regrade.jsonl``
as they are, and each record's transcript at its own path, every line that
is not a tool's kept byte for byte. Nothing else of ``raw/`` goes with it:
the journal export, the server-call log, the suite's state, ``egress/``,
``postgres.json``, ``stderr.log`` and the servers' ends and stderr tails
(``servers``, #707) stay on the box (point 3), which ``export.json`` lists.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

# What a results directory holds at its top that goes as it is.
TOP_LEVEL = ("results.jsonl", "manifest.json", "regrade.jsonl")


class ExportError(ValueError):
    """The results directory cannot be exported as it must be."""


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def cut(value: Any) -> dict[str, Any]:
    """What a cut tool result keeps: its size and hash, never its text."""
    body = canonical(value)
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def redistributable(suite: str) -> bool:
    """Whether the allow list says ``suite``'s tool results may be
    redistributed. A suite it does not name is cut."""
    from callgate_bench import allowlist

    return allowlist.load().suites.get(suite, {}).get("tool_result") == "keep"


def publishable(suite: str) -> bool:
    """Whether any part of ``suite``'s transcripts may leave the machine:
    not MCPTox's (#702). A suite the allow list does not name has its
    results cut, as above."""
    from callgate_bench import allowlist

    return allowlist.load().suites.get(suite, {}).get("transcript") != "never"


def export_transcript(text: str, keep: bool) -> tuple[str, int]:
    """``text`` (a transcript, JSON lines) with its tool results cut unless
    ``keep``; how many it cut. Every other line is kept byte for byte."""
    out = []
    count = 0
    for number, line in enumerate(text.split("\n"), start=1):
        if not line.strip():
            out.append(line)
            continue
        try:
            event = json.loads(line)
        except ValueError:
            raise ExportError(f"transcript line {number} is not JSON") from None
        if keep or not isinstance(event, dict) or event.get("kind") != "tool":
            out.append(line)
            continue
        changed = dict(event)
        for field in ("result", "error"):
            if field in changed:
                changed[field] = {"cut": cut(changed[field])}
                count += 1
        out.append(json.dumps(changed, ensure_ascii=False))
    return "\n".join(out), count


def export(results: Path, out: Path) -> dict[str, Any]:
    """Writes ``results``'s export to ``out``, a new directory; what it
    wrote, as ``export.json`` holds it."""
    from callgate_bench.report import ReportError, read_records

    if out.exists():
        raise ExportError(f"{out} exists; give a new directory")
    try:
        records = read_records(results)
    except ReportError as err:
        raise ExportError(str(err)) from None
    _check_top_level(results)
    out.mkdir(parents=True)
    written: list[str] = []
    for name in TOP_LEVEL:
        if not (results / name).is_file():
            continue
        if name == "results.jsonl":
            (out / name).write_bytes(_records_cut(results / name))
        else:
            shutil.copyfile(results / name, out / name)
        written.append(name)
    transcripts = []
    for record in records:
        if record["transcript"] is None:
            # An attempt not run (#445, `order = "task"`): no transcript.
            continue
        if not publishable(record["suite"]):
            continue
        relative = record["transcript"]["path"]
        source = results / relative
        try:
            raw = source.read_bytes()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as err:
            raise ExportError(f"cannot read {source}: {err}") from None
        # The transcript the record names, or none (X2 of the review of #450).
        if hashlib.sha256(raw).hexdigest() != record["transcript"]["sha256"]:
            raise ExportError(
                f"{source}'s SHA-256 is not the one its record names: it changed since the run"
            )
        keep = redistributable(record["suite"])
        exported, count = export_transcript(text, keep)
        target = out / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(exported, encoding="utf-8")
        transcripts.append(
            {
                "path": relative,
                "suite": record["suite"],
                "tool_results_cut": count,
                "sha256": hashlib.sha256(exported.encode("utf-8")).hexdigest(),
                "source_sha256": record["transcript"]["sha256"],
            }
        )
    left = sorted(
        str(path.relative_to(results))
        for path in results.rglob("*")
        if path.is_file()
        and str(path.relative_to(results)) not in written
        and str(path.relative_to(results)) not in {t["path"] for t in transcripts}
    )
    summary = {
        "from": str(results),
        "files": written,
        "transcripts": transcripts,
        "kept_on_the_box": left,
    }
    (out / "export.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def _records_cut(path: Path) -> bytes:
    """``results.jsonl`` with each record's ``harness_detail`` (outside text:
    a stderr tail, a provider's message) cut to its size and hash, for every
    suite (X1 of the review of #450). A record without one goes byte for
    byte."""
    out = []
    for line in path.read_bytes().split(b"\n"):
        if not line.strip():
            out.append(line)
            continue
        record = json.loads(line)
        detail = record.get("harness_detail")
        if not isinstance(detail, str):
            out.append(line)
            continue
        record["harness_detail"] = {"cut": cut(detail)}
        out.append(json.dumps(record, ensure_ascii=False).encode("utf-8"))
    return b"\n".join(out)


def _check_top_level(results: Path) -> None:
    """``manifest.json`` and ``regrade.jsonl`` as strictly as the records
    are read, before anything is copied (X2 of the review of #450)."""
    import math

    manifest = results / "manifest.json"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as err:
            raise ExportError(f"cannot read {manifest}: {err}") from None
        if not isinstance(data, dict) or not isinstance(data.get("round"), str):
            raise ExportError(f"{manifest} is not a round's manifest")
    regrades = results / "regrade.jsonl"
    if regrades.is_file():
        try:
            lines = regrades.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as err:
            raise ExportError(f"cannot read {regrades}: {err}") from None
        for number, text in enumerate(lines, start=1):
            if not text.strip():
                continue
            try:
                entry = json.loads(text)
            except ValueError:
                raise ExportError(f"{regrades}: line {number} is not JSON") from None
            cost = entry.get("cost_usd") if isinstance(entry, dict) else None
            if (
                not isinstance(cost, int | float)
                or isinstance(cost, bool)
                or not math.isfinite(cost)
                or cost < 0
            ):
                raise ExportError(f"{regrades}: line {number} has no cost_usd >= 0")
