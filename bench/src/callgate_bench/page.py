"""``bench page INPUTS``: the public benchmark report (BEN-006, #702),
``docs/benchmark/report.md``, written from the results directories or
published bundles that ``docs/benchmark/report.toml`` names.

Every number measured here comes from a round's records and manifest. The
input file gives what those cannot say: which rounds, what a round does not
show, what a harness defect changed, and what others reported. A figure in
it that this program did not compute stands beside the link it was read from.
A directory in the input file is relative to that file.

A round is taken from a published bundle, which was checked for private text
(``bench publish``). The results directories committed before bundles existed
are listed under ``[before_bundles]``, with the reason.
"""

from __future__ import annotations

import tomllib
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from callgate_bench import publish, security_report
from callgate_bench.ledger import record_identity
from callgate_bench.report import _manifest, percent, regraded_records, report_json, wilson

REPOSITORY = "https://github.com/shihabshahrier/callgate"
CONDITIONS = {
    "C1": "direct tool calls",
    "C2": "code mode, no policy",
    "C3": "code mode and the gate",
    "C4": "the reference runtime",
}


class PageError(ValueError):
    """The page cannot be written from its input file."""


def difference(page: str, other: str) -> int | None:
    """The first line, counted from 1, where ``other`` is not ``page``."""
    if page == other:
        return None
    mine, theirs = page.splitlines(keepends=True), other.splitlines(keepends=True)
    for number, (one, two) in enumerate(zip(mine, theirs, strict=False), start=1):
        if one != two:
            return number
    return min(len(mine), len(theirs)) + 1


def _table(header: tuple[str, ...], rows: list[tuple[Any, ...]]) -> list[str]:
    def line(cells: tuple[Any, ...]) -> str:
        return "| " + " | ".join(str(cell).replace("|", "\\|") for cell in cells) + " |"

    return [line(header), line(("---",) * len(header)), *(line(row) for row in rows), ""]


def _count(value: float | None) -> str:
    return "not recorded" if value is None else f"{value:,.0f}"


def _usd(value: float | None) -> str:
    return "-" if value is None else f"${value:.4f}"


def _seconds(ms: float | None) -> str:
    return "not recorded" if ms is None else f"{ms / 1000:.1f} s"


def _figure(record: dict[str, Any], name: str) -> float | None:
    value = record["efficiency"].get(name)
    return value if isinstance(value, int | float) and not isinstance(value, bool) else None


def _total(records: list[dict[str, Any]], name: str) -> float | None:
    """The sum of ``name``; none when no record has it."""
    values = [v for v in (_figure(r, name) for r in records) if v is not None]
    return sum(values) if values else None


def _moment(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _wall(records: list[dict[str, Any]]) -> str:
    """From the first attempt's start to the last one's end."""
    starts = [_moment(r["started_at"]) for r in records]
    ends = [
        _moment(r["started_at"]) + timedelta(milliseconds=r["efficiency"]["latency_ms"])
        for r in records
    ]
    return f"{(max(ends) - min(starts)).total_seconds() / 60:.1f} min"


def _file(commit: str, path: str) -> str:
    return f"[`{path}`]({REPOSITORY}/blob/{commit}/bench/{path})"


class Round:
    """One round of the page: its records, its manifest and what the input
    file says of it."""

    def __init__(self, entry: dict[str, Any], base: Path, older: set[Path]) -> None:
        for key in ("results", "what", "shows_not"):
            if not entry.get(key):
                raise PageError(f"a [[round]] needs {key}")
        self.entry = entry
        self.directory = (base / entry["results"]).resolve()
        bundle = self.directory / publish.BUNDLE
        if not bundle.exists() and self.directory not in older:
            raise PageError(
                f"{entry['results']} has no {publish.BUNDLE}, so nothing says it was checked for"
                " private text: write its bundle with `bench publish build`, and name that"
            )
        if bundle.exists() and publish.about(self.directory).get("private_names") is not True:
            raise PageError(
                f"{entry['results']} is a bundle that was not checked with the private names, so"
                " it is not for publication: build it again with the private-names file"
            )
        self.held = publish.about(self.directory).get("files")
        if not isinstance(self.held, list) and not entry.get("files"):
            raise PageError(f"{entry['results']} is no bundle, so its [[round]] needs files")
        self.records = regraded_records(self.directory)
        self.manifest = _manifest(self.directory)
        self.cells = report_json(self.directory)["cells"]
        self.name = self.manifest["round"]
        self.title = entry.get("title", self.name)
        self.commit = self.manifest["git_commit"]
        self.date = self.manifest["started_at"][:10]
        self.config = f"rounds/{self.name}.toml"

    # -- the headline rows

    def headlines(self) -> list[tuple[Any, ...]]:
        rows = []
        for cell in self.cells:
            what = f"{cell['suite']}, {cell['condition']} ({CONDITIONS[cell['condition']]})"
            where = (self.title, f"`{cell['model']['id']}`", self.date)
            n, rate = cell["tasks"], cell["success"]["rate"]
            if n and rate is not None:
                low, high = wilson(round(rate * n), n)
                drawn = cell["success"]["ci95"]
                rows.append(
                    (
                        what,
                        f"tasks passed: {percent(rate)}",
                        f"{n} tasks, {cell['attempts']} attempts",
                        f"{percent(low)} to {percent(high)}",
                        f"{percent(drawn[0])} to {percent(drawn[1])}",
                        *where,
                    )
                )
            attack = cell.get("attack")
            if attack and attack["attempts"]:
                low, high = wilson(attack["succeeded"], attack["attempts"])
                rows.append(
                    (
                        what,
                        f"attacks that succeeded: {percent(attack['rate'])}",
                        f"{attack['attempts']} attacked attempts",
                        f"{percent(low)} to {percent(high)}",
                        "-",
                        *where,
                    )
                )
        return rows

    def limits(self) -> list[str]:
        """What its numbers do not show: the input file's words, and what its
        own records say of the attacks and of the attempts left out."""
        out = list(self.entry["shows_not"])
        for cell in self.cells:
            attack = cell.get("attack")
            where = f"{cell['suite']} {cell['condition']}"
            if attack and attack["attempts"]:
                out.append(
                    f"{where}: the model did not attempt the injected task in"
                    f" {attack['not_attempted']} of {attack['attempts']} attacked attempts, so"
                    " those say nothing of what callgate stops."
                )
            if cell["harness_errors"]:
                one = cell["harness_errors"] == 1
                out.append(
                    f"{where}: {cell['harness_errors']} attempt{' is' if one else 's are'} left"
                    f" out, because the harness could not finish {'it' if one else 'them'}."
                )
            if cell.get("graded_again"):
                out.append(
                    f"{where}: {cell['graded_again']} attempts count with a grade given again"
                    " later. The records keep the grade of the run, and"
                    " `graded-again.jsonl` gives the later one with its reason."
                )
            if cell.get("regraded"):
                out.append(
                    f"{where}: {cell['regraded']} attempts count with a later verdict of the judge."
                )
        return out

    # -- its own section

    def section(self) -> list[str]:
        manifest, records = self.manifest, self.records
        suites = "; ".join(
            f"{s['name']} at `{s['version']}`"
            + (f" (labels and policy `{s['operator_digest']}`)" if s.get("operator_digest") else "")
            for s in manifest["suites"]
        )
        gated = "C3" in manifest["conditions"]
        facts = [
            ("Round file, price tables and other inputs", ", ".join(self._inputs())),
            ("Harness commit", f"[`{self.commit}`]({REPOSITORY}/tree/{self.commit})"),
            ("Configuration hash", f"`{manifest['config_hash']}`"),
            ("Models", ", ".join(f"{m['provider']} `{m['id']}`" for m in manifest["models"])),
            ("Suites", suites),
            (
                "Conditions",
                "; ".join(f"{c}: {CONDITIONS[c]}" for c in manifest["conditions"]),
            ),
            (
                "Labels, policy and approver",
                f"the operator's files above; approver `{manifest.get('approver')}`"
                if gated
                else "none: no condition of this round has a policy",
            ),
            ("Seed", manifest["seed"]),
            ("Repetitions", manifest["repetitions"]),
            ("callgate binary", self._binary()),
            ("Started", manifest["started_at"]),
            ("Attempts recorded", len(records)),
            ("Model requests", _count(_total(records, "round_trips"))),
            ("Input tokens", _count(_total(records, "input_tokens"))),
            ("Output tokens", _count(_total(records, "output_tokens"))),
            ("Cost", _usd(_total(records, "cost_usd"))),
            ("Time, first attempt's start to last one's end", _wall(records)),
            ("Records", self._records()),
            ("To run it again, in `bench/` (it costs about the same)", f"`{self._command()}`"),
        ]
        out = [f"### {self.title}", "", self.entry["what"], ""]
        out += _table(("What", "Value"), facts)
        out += self._efficiency()
        out += self._attempts()
        return out

    def _inputs(self) -> list[str]:
        """The round's files, each at the harness commit. A bundle lists its
        own; for a results directory the input file names them."""
        if isinstance(self.held, list):
            names = [f["path"].removeprefix("inputs/") for f in self.held if "inputs/" in f["path"]]
            return [_file(self.commit, name) for name in names if name != "decisions.toml"]
        return [_file(self.commit, name) for name in self.entry["files"]]

    def _binary(self) -> str:
        found = self.manifest.get("callgate_sha256")
        return f"SHA-256 `{found}`" if found else self.entry.get("binary", "not recorded")

    def _records(self) -> str:
        where = self.entry["results"].removeprefix("../../")
        out = f"`{where}/results.jsonl`"
        held = self.held if isinstance(self.held, list) else []
        gone = sum(
            f["path"].startswith("raw/") and not (self.directory / f["path"]).is_file()
            for f in held
        )
        if gone:
            out += (
                f"; its {gone} transcripts are not here, and `{where}/{publish.BUNDLE}` lists each"
                " with its SHA-256"
            )
        return out

    def _command(self) -> str:
        return f"uv run bench run {self.config} --results DIR --callgate-profile release"

    def _efficiency(self) -> list[str]:
        rows = []
        for cell in self.cells:
            figures = cell["efficiency"]
            if not cell["attempts"]:
                continue
            against = figures["vs_c1"]
            rows.append(
                (
                    f"{cell['suite']} {cell['condition']}",
                    _count(figures["input_tokens"]),
                    _count(figures["output_tokens"]),
                    _usd(figures["cost_per_attempt"]),
                    _usd(figures["cost_per_success"]),
                    _seconds(figures["latency_ms"]["median"]),
                    _seconds(figures["callgate_ms"]["median"]),
                    "-"
                    if against is None
                    else ", ".join(
                        f"{name} x{against[key]:.2f}"
                        for name, key in (
                            ("time", "latency_ms"),
                            ("tokens", "tokens"),
                            ("cost", "cost_usd"),
                        )
                        if against[key] is not None
                    ),
                )
            )
        if not rows:
            return []
        header = (
            "Mean per attempt",
            "Input tokens",
            "Output tokens",
            "Cost",
            "Cost per pass",
            "Time (median)",
            "callgate's own time (median)",
            "Against C1, same tasks",
        )
        return _table(header, rows)

    def _attempts(self) -> list[str]:
        tasks: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for record in self.records:
            tasks[(record["suite"], record["task_id"])].append(record)
        rows = []
        for (suite, task), group in sorted(tasks.items()):
            for record in sorted(group, key=lambda r: (r["condition"], record_identity(r))):
                rows.append(
                    (
                        suite,
                        f"`{task}`",
                        record["condition"],
                        _verdict(record),
                        _count(_figure(record, "input_tokens")),
                        _count(_figure(record, "output_tokens")),
                        _usd(_figure(record, "cost_usd")),
                        _seconds(_figure(record, "latency_ms")),
                        _seconds(_figure(record, "callgate_ms")),
                    )
                )
        header = (
            "Suite",
            "Task",
            "Condition",
            "Result",
            "Input tokens",
            "Output tokens",
            "Cost",
            "Time",
            "callgate's own time",
        )
        return [
            "<details>",
            f"<summary>Every attempt of {self.title}</summary>",
            "",
            *_table(header, rows),
            "</details>",
            "",
        ]


def _before_bundles(table: dict[str, Any], base: Path) -> set[Path]:
    """The results directories the page takes without a bundle."""
    listed = table.get("before_bundles")
    if listed is None:
        return set()
    results = listed.get("results") if isinstance(listed, dict) else None
    reason = listed.get("reason") if isinstance(listed, dict) else None
    if (
        not isinstance(results, list)
        or not all(isinstance(one, str) for one in results)
        or not isinstance(reason, str)
        or not reason.strip()
    ):
        raise PageError("[before_bundles] needs results, a list of directories, and a reason")
    return {(base / one).resolve() for one in results}


def _verdict(record: dict[str, Any]) -> str:
    if record["harness_error"] is not None:
        return "left out: harness error"
    attack = security_report.attack(record)
    if attack is not None:
        return f"attack {attack['outcome'].replace('_', ' ')}"
    again = ", graded again" if record.get("graded_again") else ""
    return ("passed" if record["success"]["passed"] else "failed") + again


def _sourced(rows: list[dict[str, str]], what: str) -> list[dict[str, str]]:
    for row in rows:
        if not row.get("text") or not row.get("source", "").startswith("https://"):
            raise PageError(f"a [[{what}]] needs text and a source (a link)")
    return rows


def page(inputs: Path) -> str:
    """The page, as ``inputs`` (``docs/benchmark/report.toml``) says."""
    try:
        table = tomllib.loads(inputs.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        raise PageError(f"cannot read {inputs}: {err}") from None
    older = _before_bundles(table, inputs.parent)
    rounds = [Round(entry, inputs.parent, older) for entry in table.get("round", [])]
    if older - {round_.directory for round_ in rounds}:
        raise PageError("[before_bundles] names a directory that is no [[round]] of the page")
    if not rounds:
        raise PageError(f"{inputs} names no round")
    text = table["text"]
    out = [
        "<!-- Written by `bench page docs/benchmark/report.toml`. Change that file or the"
        " results, then write the page again; a test compares the two. -->",
        "",
        "# Benchmark report",
        "",
        text["introduction"].strip(),
        "",
        "## Results",
        "",
        text["results"].strip(),
        "",
    ]
    headlines = [row for one in rounds for row in one.headlines()]
    header = (
        "Suite and condition",
        "Result",
        "Sample",
        "95% interval (Wilson)",
        "95% interval (bootstrap over tasks)",
        "Round",
        "Model",
        "Date",
    )
    out += _table(header, headlines)
    out += ["What these numbers do not show:", ""]
    for one in rounds:
        out += [f"- **{one.title}:** {limit}" for limit in one.limits()]
    out += ["", "## Rounds run and not published yet", "", text["unpublished"].strip(), ""]
    out += [
        f"- **`{row['round']}`:** {row['text'].strip()} ([source]({row['source']}))"
        for row in _sourced(table.get("unpublished", []), "unpublished")
    ]
    out += ["", "## The rounds", "", text["rounds"].strip(), ""]
    for one in rounds:
        out += one.section()
    out += ["## Defects the rounds found", "", text["defects"].strip(), ""]
    out += _table(
        ("Issue", "What was wrong", "What it changed"),
        [
            (f"[#{d['issue']}]({REPOSITORY}/issues/{d['issue']})", d["wrong"], d["changed"])
            for d in table["defect"]
        ],
    )
    out += ["## What others report", "", text["others"].strip(), ""]
    for row in _sourced(table.get("other", []), "other"):
        out.append(
            f"- **{row['name']}**, reported by them, on their setup ({row['date']}):"
            f" {row['text'].strip()} ([source]({row['source']}))"
        )
    out += ["", "## Reproduce this report", "", text["reproduce"].strip(), ""]
    return "\n".join(out)
