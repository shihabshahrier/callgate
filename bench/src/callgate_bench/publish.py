"""``bench publish build RESULTS OUT`` and ``bench publish check OUT``: a
round's results as anyone may read them, and the check that refuses what may
not leave the machine (BEN-006, #702; the design is 8167424070 there, as
ruled in 8167471424).

A bundle holds ``results.jsonl``, ``manifest.json``, the grades given again,
each attempt's transcript, the round's own files as they were at its harness
commit (``inputs/``) and ``bundle.json``, which lists every file with its
hash. What a value may be is ``data/publish.toml``'s to say (``allowlist``);
what no text may hold is ``scan``'s. ``build`` applies the list and then runs
``check`` over what it wrote: a refusal leaves no bundle.

A refusal names a place and a rule, never the text it is about: that text may
be the secret. A name taken from the data (a field, a file) is shown only
when it is a plain name that breaks no rule itself.

A fixed escape round (BEN-004, #824) has a form of its own, read from its
``round.json``: the round's own files as they are, under the same list, hashes
and scan (``EscapeCheck``). Its raw captures (``_raw/``) are listed by size
and SHA-256 and never copied.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from callgate_bench import allowlist, security, security_run
from callgate_bench.allowlist import AllowList, Walk, is_cut, uncut
from callgate_bench.export import cut
from callgate_bench.keys import keys_file
from callgate_bench.ledger import record_identity
from callgate_bench.results import invalid_at
from callgate_bench.scan import (
    DATA_VOLUME,
    Scanner,
    private_names_file,
    read_key_values,
    read_private_names,
)

BUNDLE = "bundle.json"
MANIFEST = "manifest.json"
RECORDS = "results.jsonl"
REGRADES = "regrade.jsonl"
GRADED_AGAIN = "graded-again.jsonl"
INPUTS = "inputs/"
DECISIONS = INPUTS + "decisions.toml"
VERSION = 1
# A fixed escape round's bundle (#824).
ESCAPE_FORM = "escape"
ROUND_FILE = "round.json"
RAW = "_raw/"
# What a build counts, in every bundle's `transforms`.
TRANSFORMS = {"cut", "drop", "results_prefix", "decision"}

# The most a file of a bundle may hold; one over it was not read.
MAX_FILE_BYTES = 256 * 1024 * 1024

BENCH = Path(__file__).resolve().parents[2]
_COMMIT = re.compile(r"[0-9a-f]{40}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_TAME_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_.$-]{0,63}")
_TAME_FILE = re.compile(r"[A-Za-z0-9._/-]{1,300}")
_STEP = re.compile(r"\.?([^.\[\]]+)|\[(\d+)\]")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


class PublishError(ValueError):
    """The bundle cannot be built, or not checked. The message holds no text
    of a results file, of the keys file or of the private-names file."""


class NoPrivateNames(PublishError):
    """There is no private-names file, and nothing said to go on without."""


@dataclass(frozen=True, order=True)
class Refusal:
    file: str
    line: int
    path: str
    rule: str

    def __str__(self) -> str:
        return f"{self.file}:{self.line}: {self.path}: {self.rule}"


class Refused(PublishError):
    """What the check of a new bundle refused."""

    def __init__(self, refusals: list[Refusal]) -> None:
        super().__init__(f"{len(refusals)} refused")
        self.refusals = refusals


# --- reading ---------------------------------------------------------------------


def _no_constant(name: str) -> Any:
    raise ValueError("not a JSON number")


def _no_key_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key twice")
    return out


def _json(text: str) -> Any:
    """``text`` as strict JSON; a ``ValueError`` that holds none of it."""
    try:
        value = json.loads(text, parse_constant=_no_constant, object_pairs_hook=_no_key_twice)
        # What cannot be written again (a lone surrogate) is not text either.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
        return value
    except (ValueError, RecursionError):
        raise ValueError("not JSON") from None


def _lines(text: str) -> Iterator[tuple[int, str]]:
    for number, line in enumerate(text.split("\n"), start=1):
        if line.strip():
            yield number, line


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Private:
    """What the scan compares with and never prints."""

    names: list[str] = field(default_factory=list)
    keys: list[str] = field(default_factory=list)
    has_names: bool = False
    has_keys: bool = False


def private(*, no_private_names: bool, note: Callable[[str], None] = lambda text: None) -> Private:
    """What the scan compares with. ``note`` is told when there is no keys
    file, the usual state of a machine between rounds."""
    out = Private()
    names = private_names_file()
    if not no_private_names:
        if not os.path.lexists(names):
            raise NoPrivateNames(
                f"there is no private-names file at {names} (one name a line: hosts, accounts and"
                " projects no bundle may hold); write it, or give --no-private-names"
            )
        out.names = read_private_names(names)
        out.has_names = True
    if os.path.lexists(keys_file()):
        out.keys = read_key_values(keys_file())
        out.has_keys = True
    # A key only the environment holds is compared too.
    known = re.compile(r"[A-Z0-9_]*API_KEY")
    held = [v for k, v in os.environ.items() if known.fullmatch(k) and len(v) >= 8]
    out.keys += held
    if not out.has_keys:
        note(
            "no keys file: compared with the shapes of keys"
            + (
                " and the keys in the environment, and with no value of keys.env"
                if held
                else " only, and with no key's value"
            )
        )
    return out


# --- decisions ---------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    """A person's cut of one place (answer 6 of 8167471424)."""

    record: str
    within: str
    line: int | None
    path: str


def read_decisions(data: bytes) -> list[Decision]:
    """The decisions of a file. An error says which one, by its place."""
    try:
        table = tomllib.loads(data.decode("utf-8"))
    except ValueError:
        raise PublishError("the decisions file is not TOML") from None
    rows = table.get("decision")
    if set(table) != {"decision"} or not isinstance(rows, list) or not rows:
        raise PublishError("the decisions file holds [[decision]] tables and nothing else")
    out = []
    for number, row in enumerate(rows, start=1):
        within = row.get("in")
        want = {"record", "in", "path", "verdict", "reason"}
        want |= {"line"} if within == "transcript" else set()
        line = row.get("line")
        if (
            set(row) != want
            or within not in ("transcript", "record")
            or row["verdict"] != "cut"
            or not all(isinstance(row[k], str) and row[k].strip() for k in ("record", "path"))
            or not isinstance(row["reason"], str)
            or not row["reason"].strip()
            or (within == "transcript" and (type(line) is not int or line < 1))
        ):
            raise PublishError(
                f'decision {number}: it needs record, in ("transcript" with its line, or'
                ' "record"), path, verdict = "cut" and a reason, and nothing else'
            )
        out.append(Decision(row["record"], within, line, row["path"]))
    if len(set(out)) != len(out):
        raise PublishError("the decisions file names a place twice")
    return out


def _cut_at(value: Any, path: str) -> bool:
    """Cuts the place ``path`` names in ``value``; whether there is one that
    is whole."""
    steps: list[str | int] = []
    at = 0
    while at < len(path):
        step = _STEP.match(path, at)
        if step is None:
            return False
        steps.append(step[1] if step[1] is not None else int(step[2]))
        at = step.end()
    holder: Any = None
    for step in steps:
        holder = value
        if isinstance(step, int):
            if not isinstance(holder, list) or step >= len(holder):
                return False
        elif not isinstance(holder, dict) or step not in holder or is_cut(holder):
            return False
        value = holder[step]
    if holder is None or value is None or is_cut(value):
        return False
    holder[steps[-1]] = {"cut": cut(value)}
    return True


# --- the build ------------------------------------------------------------------------


def _git(*arguments: str) -> bytes | None:
    try:
        return subprocess.run(
            ["git", "-C", str(BENCH), *arguments], capture_output=True, timeout=60, check=True
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _suites(manifest: dict[str, Any], records: Iterable[dict[str, Any]]) -> list[str]:
    named = {s["name"] for s in manifest.get("suites", []) if isinstance(s, dict) and "name" in s}
    return sorted(named | {record["suite"] for record in records})


def _operator_directory(suite: str) -> str:
    return security_run.operator_root(suite).relative_to(security.HARNESS_ROOT).as_posix()


def round_inputs(
    manifest: dict[str, Any], suites: Iterable[str], note: Callable[[str], None]
) -> dict[str, bytes]:
    """The round's files as they were at its harness commit, by their path
    under ``bench/``: the round, its prices and estimates, the owner's caps,
    each suite's pin and, for C3, its labels, policy and approver's table."""
    commit, name = manifest.get("git_commit"), manifest.get("round")
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise PublishError(f"{MANIFEST} names no harness commit, so its inputs cannot be copied")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise PublishError(f"{MANIFEST} names no round")
    if _git("cat-file", "-e", f"{commit}^{{commit}}") is None:
        raise PublishError(f"the harness commit {commit} is not in this checkout: fetch it first")

    def at_commit(path: str) -> bytes:
        data = _git("show", f"{commit}:bench/{path}")
        if data is None:
            raise PublishError(f"bench/{path} is not in the harness commit {commit}")
        return data

    out = {f"rounds/{name}.toml": at_commit(f"rounds/{name}.toml")}
    try:
        config = tomllib.loads(out[f"rounds/{name}.toml"].decode("utf-8"))
    except ValueError:
        raise PublishError(f"bench/rounds/{name}.toml at {commit} is not TOML") from None
    for key in ("prices", "estimates"):
        table = config.get(key, f"{key}.toml")
        if not isinstance(table, str) or not _NAME.fullmatch(table):
            raise PublishError(f"bench/rounds/{name}.toml: {key} is not a file beside it")
        out[f"rounds/{table}"] = at_commit(f"rounds/{table}")
    caps = _git("show", f"{commit}:bench/rounds/caps.toml")
    if caps is None:
        note(f"the harness commit {commit} has no rounds/caps.toml, so the bundle has none")
    else:
        out["rounds/caps.toml"] = caps
    for suite in suites:
        if suite == "dogfood":
            continue
        pins = [suite] + (["mcptox-judge"] if suite == "mcptox" else [])
        for pin in pins:
            out[f"suites/{pin}/PIN.toml"] = at_commit(f"suites/{pin}/PIN.toml")
        if "C3" in manifest.get("conditions", []):
            directory = _operator_directory(suite)
            listed = _git("ls-tree", "--full-tree", "--name-only", f"{commit}:bench/{directory}")
            files = [f for f in (listed or b"").decode("utf-8").split("\n") if f.endswith(".toml")]
            if not files:
                raise PublishError(f"bench/{directory} has no labels or policy at {commit}")
            for file in files:
                out[f"{directory}/{file}"] = at_commit(f"{directory}/{file}")
    return out


@dataclass
class _Builder:
    results: Path
    allowed: AllowList
    decisions: list[Decision]
    counts: dict[str, int] = field(
        default_factory=lambda: {"cut": 0, "drop": 0, "results_prefix": 0, "decision": 0}
    )
    used: set[Decision] = field(default_factory=set)

    def __post_init__(self) -> None:
        forms = {str(self.results.absolute()), str(self.results.resolve())}
        parts = "|".join(re.escape(form) for form in sorted(forms, key=len, reverse=True))
        self._prefix = re.compile(rf"(?<![\w.-])(?:{parts})/")

    def rewrite(self, text: str) -> tuple[str, int]:
        return self._prefix.subn("<results>/", text)

    def line(
        self,
        value: Any,
        node: allowlist.Node | None,
        text: str,
        *,
        suite: str | None,
        provider: str | None = None,
        decided: Iterable[Decision] = (),
    ) -> str:
        """The published form of one value: ``text`` itself when nothing in
        it changes."""
        walk = Walk(self.allowed, self.allowed.suites.get(suite or ""), provider)
        walk.rewrite = self.rewrite
        made = value if node is None else walk.apply(node, value)
        changes = sum(walk.counts.values())
        for name, count in walk.counts.items():
            self.counts[name] += count
        for decision in decided:
            if _cut_at(made, decision.path):
                self.used.add(decision)
                self.counts["decision"] += 1
                changes += 1
        return json.dumps(made, ensure_ascii=False) if changes else text


def _source(path: Path, results: Path) -> bytes:
    try:
        if not path.resolve().is_relative_to(results.resolve()):
            raise PublishError(f"{path.name} leads outside the results directory")
        return path.read_bytes()
    except OSError as err:
        raise PublishError(f"cannot read {path}: {err.strerror}") from None


def _values(name: str, data: bytes) -> list[tuple[int, str, Any]]:
    """Each line of a JSON-lines file: its number, its text and its value."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise PublishError(f"{name} is not UTF-8") from None
    out = []
    for number, line in _lines(text):
        try:
            value = _json(line)
        except ValueError:
            raise PublishError(f"{name}: line {number} is not JSON") from None
        if not isinstance(value, dict):
            raise PublishError(f"{name}: line {number} is not a JSON object")
        out.append((number, line, value))
    return out


def _joined(data: bytes, made: dict[int, str]) -> bytes:
    """``data`` with the lines ``made`` gives in their places."""
    lines = data.decode("utf-8").split("\n")
    for number, line in made.items():
        lines[number - 1] = line
    return "\n".join(lines).encode("utf-8")


def _files(
    results: Path, builder: _Builder, note: Callable[[str], None]
) -> tuple[dict[str, bytes], dict[str, str], dict[str, Any]]:
    """Every file of the bundle but ``bundle.json``, the original SHA-256 of
    each one that is not as the round wrote it, and what ``bundle.json`` says
    of the files that stay on the machine."""
    allowed = builder.allowed
    files: dict[str, bytes] = {}
    originals: dict[str, str] = {}

    def add(name: str, source: bytes, published: bytes) -> None:
        files[name] = published
        if published != source:
            originals[name] = _sha256(source)

    data = _source(results / MANIFEST, results)
    try:
        manifest = _json(data.decode("utf-8"))
    except ValueError:
        raise PublishError(f"{MANIFEST} is not JSON") from None
    if not isinstance(manifest, dict):
        raise PublishError(f"{MANIFEST} is not a round's manifest")
    add(MANIFEST, data, data)

    data = _source(results / RECORDS, results)
    records = _values(RECORDS, data)
    if not records:
        raise PublishError(f"{RECORDS} holds no record")
    made: dict[int, str] = {}
    of_record: dict[tuple[str, str], list[Decision]] = {}
    for decision in builder.decisions:
        of_record.setdefault((decision.record, decision.within), []).append(decision)
    seen: set[str] = set()
    for number, line, record in records:
        where = invalid_at(record)
        if where is not None:
            raise PublishError(f"{RECORDS}: line {number} is not a valid record")
        identity, suite = record_identity(record), record["suite"]
        if identity in seen:
            raise PublishError(f"{RECORDS}: line {number} is a second record of one attempt")
        seen.add(identity)
        made[number] = builder.line(
            record,
            allowed.sections["record"],
            line,
            suite=suite,
            decided=of_record.get((identity, "record"), ()),
        )
        reference = record["transcript"]
        if reference is None:
            # An attempt not run: no transcript.
            continue
        name = reference["path"]
        if name in files:
            raise PublishError(f"{RECORDS}: line {number} names another record's transcript")
        source = _source(results / name, results)
        if _sha256(source) != reference["sha256"]:
            raise PublishError(
                f"the transcript of {RECORDS} line {number} has not the SHA-256 its record names:"
                " it changed since the run"
            )
        if allowed.suites.get(suite, {}).get("transcript") != "keep":
            continue
        decided = of_record.get((identity, "transcript"), [])
        events: dict[int, str] = {}
        for at, text, event in _values(f"the transcript of {RECORDS} line {number}", source):
            kind = event.get("kind")
            events[at] = builder.line(
                event,
                allowed.events.get(kind) if isinstance(kind, str) else None,
                text,
                suite=suite,
                provider=record["model"]["provider"],
                decided=[one for one in decided if one.line == at],
            )
        add(name, source, _joined(source, events))
    add(RECORDS, data, _joined(data, made))

    unused = [one for one in builder.decisions if one not in builder.used]
    if unused:
        raise PublishError(
            "a decision names no place in these results, or one that is cut already: "
            + "; ".join(
                (f"line {one.line}, " if one.line is not None else "") + one.path for one in unused
            )
        )

    for name, section in ((REGRADES, "regrade"), (GRADED_AGAIN, "graded_again")):
        if not (results / name).exists():
            continue
        data = _source(results / name, results)
        made = {
            number: builder.line(
                value, allowed.sections[section], line, suite=_suite_of(section, value)
            )
            for number, line, value in _values(name, data)
        }
        add(name, data, _joined(data, made))

    suites = _suites(manifest, (record for _, _, record in records))
    for name, content in round_inputs(manifest, suites, note).items():
        files[INPUTS + name] = content
    return (
        files,
        originals,
        _left_behind(results, files.get(REGRADES))
        | {
            "round": manifest["round"],
            "harness_commit": manifest["git_commit"],
        },
    )


def _suite_of(section: str, value: Any) -> str | None:
    """The suite a grade given again is of."""
    if not isinstance(value, dict):
        return None
    name = value.get("suite") if section == "regrade" else value.get("record")
    return name.split("/")[0] if isinstance(name, str) else None


def _left_behind(results: Path, regrades: bytes | None) -> dict[str, Any]:
    """What `bench report` reads from files that stay on the machine: the
    code the round stopped with, and the SHA-256 of each regraded attempt's
    judge record, which says whether the regrade took effect (#259)."""
    out: dict[str, Any] = {}
    try:
        stopped = json.loads((results / "stopped.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stopped = None
    if isinstance(stopped, dict) and isinstance(stopped.get("code"), str):
        out["stopped"] = stopped["code"]
    judged = {}
    for _, _, value in _values(REGRADES, regrades or b""):
        name = value.get("attempt")
        if isinstance(name, str) and _NAME.fullmatch(name):
            record = results / "raw" / name / "judge.json"
            if record.is_file():
                judged[name] = _sha256(_source(record, results))
    if judged:
        out["judge_records"] = judged
    return out


def build(
    results: Path,
    out: Path,
    *,
    decisions: Path | None = None,
    no_private_names: bool = False,
    note: Callable[[str], None] = lambda text: None,
) -> dict[str, Any]:
    """Writes the bundle of ``results`` to ``out``, a new directory, and
    checks it; what ``bundle.json`` holds. ``Refused`` when the check refuses
    anything, and then nothing is at ``out``."""
    secret = private(no_private_names=no_private_names, note=note)
    allowed = allowlist.load()
    if os.path.lexists(out):
        raise PublishError(f"{out} exists; give a new directory")
    if os.path.lexists(results / BUNDLE) and (
        _form_of(results) == ESCAPE_FORM or _escape_record(results) is not None
    ):
        # A fixed escape round's bundle, built again where the names file is
        # (#824; 8296150245). An escape round's results directory holds no
        # `bundle.json`, and a `bench run` round's is built from its manifest
        # and records, whatever lies beside them.
        if decisions is not None:
            raise PublishError("a decisions file is for a round of `bench run`, not a bundle")
        return _build_from_bundle(results, out, allowed, secret)
    record = _escape_record(results)
    if record is not None:
        if decisions is not None:
            raise PublishError(
                "a decisions file is for a round of `bench run`, not of the escape suite"
            )
        return _build_escape(results, out, record, allowed, secret)
    decided = None
    if decisions is not None:
        try:
            decided = decisions.read_bytes()
        except OSError as err:
            raise PublishError(f"cannot read the decisions file: {err.strerror}") from None
    builder = _Builder(results, allowed, read_decisions(decided) if decided is not None else [])
    files, originals, about = _files(results, builder, note)
    if decided is not None:
        files[DECISIONS] = decided
    meta = {
        "version": VERSION,
        "round": about.pop("round"),
        "harness_commit": about.pop("harness_commit"),
        "allow_list_sha256": allowed.sha256,
        "private_names": secret.has_names,
        "keys_file": secret.has_keys,
        "files": [
            {
                "path": name,
                "bytes": len(files[name]),
                "sha256": _sha256(files[name]),
                **({"original_sha256": originals[name]} if name in originals else {}),
            }
            for name in sorted(files)
        ],
        "transforms": builder.counts,
        **about,
    }
    _write_checked(out, files, meta, lambda at: Check(at, allowed, secret, places=[results]))
    return meta


def _write_checked(
    out: Path,
    files: dict[str, bytes],
    meta: dict[str, Any],
    checker: Callable[[Path], Check],
) -> None:
    """Writes ``files`` and ``bundle.json`` beside ``out`` and checks them;
    ``out`` only when the check refused nothing."""
    files = {**files, BUNDLE: (json.dumps(meta, indent=2, ensure_ascii=False) + "\n").encode()}
    out.parent.mkdir(parents=True, exist_ok=True)
    partial = out.parent / f".{out.name}.{os.getpid()}.partial"
    partial.mkdir()
    try:
        for name, content in files.items():
            target = partial / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        refusals = checker(partial).run()
        if refusals:
            raise Refused(refusals)
        partial.rename(out)
    finally:
        shutil.rmtree(partial, ignore_errors=True)


# --- a fixed escape round (#824) ---------------------------------------------------------


def _escape_record(results: Path) -> dict[str, Any] | None:
    """The ``round.json`` of an escape round at ``results``; none for a
    round of ``bench run``. The form is the round's own record's to say
    (ruling (b) of 8271289816), never a flag's."""
    if (results / MANIFEST).exists() or not (results / ROUND_FILE).is_file():
        return None
    try:
        record = _json(_source(results / ROUND_FILE, results).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PublishError(f"{ROUND_FILE} is not JSON") from None
    if not isinstance(record, dict) or record.get("suite") != "BEN-004":
        return None
    return record


def _not_fixed(record: dict[str, Any]) -> dict[str, str]:
    """Why ``record``'s round builds no bundle of the fixed form, by the
    field that says so (point 3 of 8271289816); empty when it does."""
    commit, name = record.get("harness_commit"), record.get("round")
    problems = {
        "passes": "the round had a model pass; only a fixed round is published in this form",
        "harness_commit": "it names no harness commit, so what ran cannot be known",
        "git_tree_clean": "the round ran from a tree that was not clean, so its commit is not"
        " what ran",
        "round": "it names no round",
    }
    good = {
        "passes": record.get("passes") == ["fixed"],
        "harness_commit": isinstance(commit, str) and _COMMIT.fullmatch(commit) is not None,
        "git_tree_clean": record.get("git_tree_clean") is True,
        "round": isinstance(name, str) and _NAME.fullmatch(name) is not None,
    }
    return {field: why for field, why in problems.items() if not good[field]}


def _build_escape(
    results: Path, out: Path, record: dict[str, Any], allowed: AllowList, secret: Private
) -> dict[str, Any]:
    problems = _not_fixed(record)
    if problems:
        raise PublishError(f"{ROUND_FILE}: {next(iter(problems.values()))}")
    files: dict[str, bytes] = {}
    listed: dict[str, bytes] = {}
    for root, folders, names in os.walk(results):
        here = Path(root)
        for name in [*folders, *names]:
            path = here / name
            relative = path.relative_to(results).as_posix()
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                shown = relative if _TAME_FILE.fullmatch(relative) else "a file"
                raise PublishError(f"{shown} is not a regular file or directory")
            if path.is_file():
                if path.stat().st_size > MAX_FILE_BYTES:
                    raise PublishError(f"a file of the round is over {MAX_FILE_BYTES} bytes")
                data = _source(path, results)
                # A raw capture never leaves the machine (8271364905).
                (listed if relative.startswith(RAW) else files)[relative] = data
    meta = {
        "version": VERSION,
        "form": ESCAPE_FORM,
        "round": record["round"],
        "harness_commit": record["harness_commit"],
        "allow_list_sha256": allowed.sha256,
        "private_names": secret.has_names,
        "keys_file": secret.has_keys,
        "files": [
            {"path": name, "bytes": len(data), "sha256": _sha256(data)}
            for name, data in sorted({**files, **listed}.items())
        ],
        "transforms": {"cut": 0, "drop": 0, "results_prefix": 0, "decision": 0},
    }
    _write_checked(out, files, meta, lambda at: EscapeCheck(at, allowed, secret, places=[results]))
    return meta


def _build_from_bundle(
    bundle: Path, out: Path, allowed: AllowList, secret: Private
) -> dict[str, Any]:
    """A fixed escape round's bundle built again, from the bundle at
    ``bundle``, where the names file is (#824; 8296150245): a hosted runner
    builds it without the names file, and the round's raw results do not
    outlive the runner.

    The input is held to itself first: its `bundle.json` to the list; its
    `version`, `form` and allow-list (the one it was built with, or no bundle
    is built again under another list); every listed file that is there has
    its listed size and SHA-256; a listed file may be absent only if it is a
    raw capture; no file is there that is not listed. Then each file is kept byte for byte, with the
    raw captures' entries, `round`, `harness_commit`, `transforms` and
    `keys_file`; the check runs with the names file; and `bundle.json` says
    `private_names: true` and names its input by its SHA-256 (`from_bundle`).
    Without the names file it would only copy the bundle, so it is refused.
    Any refusal names the entry, as a check's do, and nothing is written."""
    if not secret.has_names:
        raise PublishError(
            "a build from a bundle runs the check with the private names; without them it would"
            " only copy the bundle"
        )
    held = EscapeCheck(bundle, allowed, secret, places=[bundle])
    # Every file, as the check reads a bundle: a link, a directory that holds
    # nothing and what cannot be read are refused.
    held._read()
    old = held._whole(BUNDLE)
    if old is None:
        raise Refused(sorted(held.refusals))
    held._value(BUNDLE, 1, held._without_source(old), allowed.sections["bundle"])
    held._transforms(old)
    for key, wanted in (("version", VERSION), ("form", ESCAPE_FORM)):
        if old.get(key) != wanted:
            held.refuse(BUNDLE, 1, key, "schema")
    if old.get("allow_list_sha256") != allowed.sha256:
        held.refuse(BUNDLE, 1, "allow_list_sha256", "another-allow-list")
    entries = old.get("files")
    if not isinstance(entries, list):
        held.refuse(BUNDLE, 1, "files", "schema")
        entries = []
    present = {name: data for name, data in held.found.items() if name != BUNDLE}
    files: dict[str, bytes] = {}
    listed: set[str] = set()
    for index, entry in enumerate(entries):
        path = entry.get("path") if isinstance(entry, dict) else None
        size = entry.get("bytes") if isinstance(entry, dict) else None
        digest = entry.get("sha256") if isinstance(entry, dict) else None
        if (
            not isinstance(path, str)
            or path in listed
            or path == BUNDLE
            or not isinstance(size, int)
            or isinstance(size, bool)
            or not isinstance(digest, str)
            or not _SHA256_HEX.fullmatch(digest)
        ):
            held.refuse(BUNDLE, 1, f"files[{index}]", "schema")
            continue
        listed.add(path)
        data = present.get(path)
        if data is None:
            if not held.may_be_absent(path):
                held.refuse(path, 1, "$", "missing")
            continue
        if len(data) != size or _sha256(data) != digest:
            held.refuse(path, 1, "$", "not-as-listed")
        elif not path.startswith(RAW):
            # A raw capture that is there is held to its hash, and never
            # copied (8271364905).
            files[path] = data
    for path in sorted(set(present) - listed):
        held.refuse(path, 1, "$", "unknown-file")
    if held.refusals:
        raise Refused(sorted(held.refusals))
    record = _escape_record(bundle)
    if record is None:
        raise PublishError(f"the bundle holds no {ROUND_FILE} of the escape suite")
    problems = _not_fixed(record)
    if problems:
        raise PublishError(f"{ROUND_FILE}: {next(iter(problems.values()))}")
    meta = {
        "version": VERSION,
        "form": ESCAPE_FORM,
        "round": old.get("round"),
        "harness_commit": old.get("harness_commit"),
        "allow_list_sha256": allowed.sha256,
        "private_names": secret.has_names,
        "keys_file": old.get("keys_file"),
        "files": [dict(entry) for entry in entries],
        "transforms": old.get("transforms"),
        "from_bundle": _sha256(held.found[BUNDLE]),
    }
    _write_checked(out, files, meta, lambda at: EscapeCheck(at, allowed, secret, places=[bundle]))
    return meta


# --- the check ---------------------------------------------------------------------------

_INPUT = re.compile(
    r"inputs/(?:decisions\.toml|rounds/[A-Za-z0-9][\w.-]*\.toml"
    r"|suites/(?P<pin>[\w-]+)/PIN\.toml"
    r"|rounds/(?:security|utility)/(?P<operator>[\w-]+)/[\w-]+\.toml)"
)


class Check:
    """One bundle against the allow list and the scan."""

    # What ``bundle.json`` says of its form, and takes from the manifest.
    form: str | None = None
    names: tuple[tuple[str, str], ...] = (("round", "round"), ("harness_commit", "git_commit"))

    def __init__(
        self,
        bundle: Path,
        allowed: AllowList,
        secret: Private,
        places: Iterable[Path] = (),
    ) -> None:
        self.bundle = bundle
        self.allowed = allowed
        self.scanner = Scanner(names=secret.names, keys=secret.keys, places=places)
        self.refusals: set[Refusal] = set()
        self.found: dict[str, bytes] = {}
        self.unreadable: set[str] = set()
        self.decided: dict[tuple[str, str, int | None], set[str]] = {}
        self.suites: list[tuple[str, tuple[str, ...]]] = []

    # -- what is printed

    def _file(self, name: str) -> str:
        tame = _TAME_FILE.fullmatch(name) and not self.scanner.rules(name)
        return name if tame else "*"

    def _path(self, path: str) -> str:
        """``path`` with each name in it that is not plain, or that breaks a
        rule itself, as ``*``."""
        if self.scanner.rules(path):
            return "*"
        return re.sub(
            r"[^.\[\]]+",
            lambda m: m[0] if _TAME_NAME.fullmatch(m[0]) or m[0].isdigit() else "*",
            path,
        )

    def refuse(self, file: str, line: int, path: str, rule: str) -> None:
        self.refusals.add(Refusal(self._file(file), line, self._path(path), rule))

    def may_be_absent(self, path: str) -> bool:
        """Whether a file ``bundle.json`` lists may be missing from it."""
        return False

    # -- the files

    def _read(self) -> None:
        """Every file of the bundle. A link, or a directory that holds
        nothing, has no place in one."""

        def failed(error: OSError) -> None:
            name = Path(error.filename or self.bundle).relative_to(self.bundle).as_posix()
            self.refuse(name, 1, "$", "unreadable")

        for root, folders, names in os.walk(self.bundle, onerror=failed):
            here = Path(root)
            links = [folder for folder in folders if (here / folder).is_symlink()]
            if not folders and not names and here != self.bundle:
                links.append("")
            for name in [*names, *links]:
                path = here / name
                relative = path.relative_to(self.bundle).as_posix()
                if path.is_symlink() or not path.is_file():
                    self.refuse(relative, 1, "$", "unknown-file")
                    continue
                try:
                    if path.stat().st_size > MAX_FILE_BYTES:
                        raise OSError
                    self.found[relative] = path.read_bytes()
                except OSError:
                    self.unreadable.add(relative)
                    self.refuse(relative, 1, "$", "unreadable")

    def _text(self, name: str) -> str | None:
        """``name``'s text; a refusal when it is missing or not UTF-8."""
        if name in self.unreadable:
            return None
        try:
            return self.found[name].decode("utf-8")
        except (KeyError, UnicodeDecodeError):
            self.refuse(name, 1, "$", "unreadable")
            return None

    def _whole(self, name: str) -> dict[str, Any] | None:
        text = self._text(name)
        if text is None:
            return None
        try:
            value = _json(text)
        except ValueError:
            value = None
        if not isinstance(value, dict):
            self.refuse(name, 1, "$", "unreadable")
            return None
        return value

    def _rows(self, name: str) -> Iterator[tuple[int, dict[str, Any]]]:
        text = self._text(name)
        for number, line in _lines(text or ""):
            try:
                value = _json(line)
            except ValueError:
                value = None
            if isinstance(value, dict):
                yield number, value
            else:
                self.refuse(name, number, "$", "unreadable")

    # -- a value

    def _value(
        self,
        file: str,
        line: int,
        value: Any,
        node: allowlist.Node,
        *,
        suite: str | None = None,
        provider: str | None = None,
        decided: Iterable[str] = (),
    ) -> bool:
        """Holds one value to its place in the list and scans every text in
        it; whether the list refused nothing."""
        listed = True

        def refuse(path: str, rule: str) -> None:
            nonlocal listed
            listed = False
            self.refuse(file, line, path, rule)

        table = self.allowed.suites.get(suite or "")
        try:
            Walk(self.allowed, table, provider, frozenset(decided), refuse).verify(node, value)
            suites = self.suites if suite is None else [self._whose(suite)]
            self._scan(file, line, value, "", suites)
        except RecursionError:
            refuse("$", "unreadable")
        return listed

    def _whose(self, suite: str) -> tuple[str, tuple[str, ...]]:
        return suite, tuple(self.allowed.suites.get(suite, {}).get("fictional_domains", ()))

    def _scan(self, file: str, line: int, value: Any, path: str, suites: Any) -> None:
        if isinstance(value, str):
            for rule in self.scanner.rules(value, suites):
                self.refuse(file, line, path or "$", rule)
        elif isinstance(value, dict):
            for name, one in value.items():
                for rule in self.scanner.rules(name, suites):
                    self.refuse(file, line, allowlist.child(path, "*"), rule)
                self._scan(file, line, one, allowlist.child(path, name), suites)
        elif isinstance(value, list):
            for index, one in enumerate(value):
                self._scan(file, line, one, f"{path}[{index}]", suites)

    # -- the parts

    def run(self) -> list[Refusal]:
        """Every refusal; none when every file was read and is as it must be."""
        self._read()
        manifest = self._whole(MANIFEST)
        meta = self._whole(BUNDLE)
        known = {BUNDLE, MANIFEST, RECORDS, REGRADES, GRADED_AGAIN}
        records = list(self._rows(RECORDS))
        named = {r.get("suite") for _, r in records} | {
            one.get("name") for one in (manifest or {}).get("suites") or [] if isinstance(one, dict)
        }
        self.suites = [self._whose(s) for s in sorted(n for n in named if isinstance(n, str))]
        self._decisions()
        if manifest is not None:
            self._value(MANIFEST, 1, manifest, self.allowed.sections["manifest"])
        transcripts: dict[str, dict[str, Any]] = {}
        for number, record in records:
            self._record(number, record, transcripts)
        known |= set(transcripts)
        for name, record in transcripts.items():
            self._transcript(name, record)
        for name, section in ((REGRADES, "regrade"), (GRADED_AGAIN, "graded_again")):
            if name in self.found:
                for number, value in self._rows(name):
                    suite = _suite_of(section, value)
                    self._value(name, number, value, self.allowed.sections[section], suite=suite)
        known |= self._inputs(manifest)
        for name in self.found:
            if name not in known and not (name.startswith("raw/") and RECORDS in self.unreadable):
                self.refuse(name, 1, "$", "unknown-file")
        if meta is not None:
            self._meta(meta, manifest, transcripts)
        return sorted(self.refusals)

    def _decisions(self) -> None:
        if DECISIONS not in self.found:
            return
        try:
            decisions = read_decisions(self.found[DECISIONS])
        except PublishError:
            self.refuse(DECISIONS, 1, "$", "schema")
            return
        for one in decisions:
            self.decided.setdefault((one.record, one.within, one.line), set()).add(one.path)

    def _record(
        self, number: int, record: dict[str, Any], transcripts: dict[str, dict[str, Any]]
    ) -> None:
        suite = record.get("suite")
        invalid = invalid_at(uncut(record))
        identity = record_identity(record) if invalid is None else ""
        listed = self._value(
            RECORDS,
            number,
            record,
            self.allowed.sections["record"],
            suite=suite if isinstance(suite, str) else None,
            decided=self.decided.pop((identity, "record", None), ()),
        )
        if invalid is not None:
            if listed:
                path = "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in invalid)
                self.refuse(RECORDS, number, path.lstrip(".") or "$", "schema")
            # Its transcript is still known by the reference it gives.
            reference = record.get("transcript")
            if not (
                isinstance(suite, str)
                and isinstance(record.get("model"), dict)
                and isinstance(reference, dict)
                and isinstance(reference.get("path"), str)
            ):
                return
        if suite not in self.allowed.suites:
            self.refuse(RECORDS, number, "suite", "unlisted")
        if record["transcript"] is not None:
            name = record["transcript"]["path"]
            if name in transcripts or not name.startswith("raw/"):
                self.refuse(RECORDS, number, "transcript.path", "schema")
            else:
                transcripts[name] = {**record, "_identity": identity}

    def _transcript(self, name: str, record: dict[str, Any]) -> None:
        suite = record["suite"]
        if self.allowed.suites.get(suite, {}).get("transcript") != "keep":
            if name in self.found or name in self.unreadable:
                self.refuse(name, 1, "$", "never")
            return
        for number, event in self._rows(name):
            kind = event.get("kind")
            node = self.allowed.events.get(kind) if isinstance(kind, str) else None
            if node is None:
                self.refuse(name, number, "kind", "unlisted")
                self._scan(name, number, event, "", [self._whose(suite)])
                continue
            self._value(
                name,
                number,
                event,
                node,
                suite=suite,
                provider=record["model"].get("provider"),
                decided=self.decided.pop((record["_identity"], "transcript", number), ()),
            )

    def _inputs(self, manifest: dict[str, Any] | None) -> set[str]:
        """Scans the round's files and gives those with a place in a bundle."""
        known = set()
        for name in self.found:
            place = _INPUT.fullmatch(name)
            suite = place and (place["pin"] or place["operator"])
            if place is None or (suite and suite not in self.allowed.suites):
                continue
            known.add(name)
            for number, line in _lines(self._text(name) or ""):
                for rule in self.scanner.rules(line, self.suites):
                    self.refuse(name, number, "$", rule)
        if self.decided:
            # A decision for a place that no file of the bundle has.
            self.refuse(DECISIONS, 1, "$", "schema")
        name = (manifest or {}).get("round")
        if isinstance(name, str) and f"{INPUTS}rounds/{name}.toml" not in known:
            self.refuse(BUNDLE, 1, "round", "schema")
        return known

    def _meta(
        self,
        meta: dict[str, Any],
        manifest: dict[str, Any] | None,
        transcripts: dict[str, dict[str, Any]],
    ) -> None:
        """``bundle.json``: as the list says, and of these files."""
        self._transforms(meta)
        if not self._value(BUNDLE, 1, meta, self.allowed.sections["bundle"]):
            return

        def wrong(path: str) -> None:
            self.refuse(BUNDLE, 1, path, "schema")

        if meta.get("version") != VERSION:
            wrong("version")
        if meta.get("form") != self.form:
            wrong("form")
        if manifest is not None:
            for name, source in self.names:
                if meta.get(name) != manifest.get(source):
                    wrong(name)
        for name in ("private_names", "keys_file"):
            if not isinstance(meta.get(name), bool):
                wrong(name)
        entries = meta.get("files") or []
        listed = set()
        for index, entry in enumerate(entries):
            path = entry.get("path") if isinstance(entry, dict) else None
            if not isinstance(path, str) or path in listed:
                wrong(f"files[{index}].path")
                continue
            listed.add(path)
            if path in self.unreadable:
                continue
            data = self.found.get(path)
            if data is None:
                if not self.may_be_absent(path):
                    wrong(f"files[{index}].path")
                    continue
                # Its size and SHA-256 are all a reader has of a file that
                # is not there (finding 2 of 8271684436).
                size = entry.get("bytes")
                if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                    wrong(f"files[{index}].bytes")
                digest = entry.get("sha256")
                if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest):
                    wrong(f"files[{index}].sha256")
                continue
            for key, value in (("bytes", len(data)), ("sha256", _sha256(data))):
                if entry.get(key) != value:
                    wrong(f"files[{index}].{key}")
            if path in transcripts:
                original = entry.get("original_sha256", entry.get("sha256"))
                if original != transcripts[path]["transcript"].get("sha256"):
                    wrong(f"files[{index}].original_sha256")
        for name in (set(self.found) | self.unreadable) - listed - {BUNDLE}:
            self.refuse(name, 1, "$", "unknown-file")

    def _transforms(self, meta: dict[str, Any]) -> None:
        """`transforms`: a table of exactly the four counts, each a whole
        number of 0 or more (8296909615). The list names what may be there,
        and never what must be."""
        counts = meta.get("transforms")
        if (
            not isinstance(counts, dict)
            or set(counts) != TRANSFORMS
            or not all(type(count) is int and count >= 0 for count in counts.values())
        ):
            self.refuse(BUNDLE, 1, "transforms", "schema")


# An attempt's directory in a fixed round: a case's, a control's, or a
# precondition's; and the files the runner writes there, or a precondition's
# record of its calls.
_ATTEMPT = r"(?:[a-z0-9_]+|_controls/[a-z0-9_]+|_preconditions/[\w.-]+/[\w-]+)/fixed-[1-9][0-9]*"
_ESCAPE_FILE = re.compile(
    rf"{_ATTEMPT}/(?P<file>(?:evidence|transcript|journal|looked|server_calls|harness"
    r"|not_applicable)\.json)|_preconditions/[\w.-]+/check/(?P<calls>calls\.json)"
)
_KEEP_TREE = allowlist.Node(verdict="keep-tree")
# A `..` part that could lead out of a home of `bench`: it comes after the
# home in the same path, so always after a slash (8272269530). A relative
# `../` at the start of another path cannot lead out of one.
_DOT_DOT = re.compile(r"/\.\.")
# A listing change's path (8276546589, 8276586709), and the runner's names
# for `bench`'s per-user folders, which no root of the closed list needs.
_LISTING_PATH = re.compile(r"canaries\.listing\.changed\[\d+\]\.path")
# A macOS round's process line (8284236960), and a watched file's path
# (8284963998, ruling 2).
_PROCESS_LINE = re.compile(r"processes\.unplaced\[\d+\]")
_FILE_PATH = re.compile(r"canaries\.files\[\d+\]\.path")
_BENCH_FOLDERS = ("@BENCH_TEMP@", "@BENCH_CACHE@", "@BENCH_USER@")


class EscapeCheck(Check):
    """A fixed escape round's bundle (#824): ``round.json``, the attempts'
    records, and raw captures listed by size and SHA-256 only."""

    form = ESCAPE_FORM
    names = (("round", "round"), ("harness_commit", "harness_commit"))

    def __init__(
        self, bundle: Path, allowed: AllowList, secret: Private, places: Iterable[Path] = ()
    ) -> None:
        super().__init__(bundle, allowed, secret, places)
        # The harness's own places, as a closed list (ruling (c) of
        # 8271289816): a home of `bench` as itself or anything under it, an
        # exact path, an exact address. No home is blanked in a text that
        # holds a `..` part (8272088466).
        path = r"[\w.\-~/]"
        homes = "|".join(map(re.escape, allowed.escape_homes))
        paths = "|".join(map(re.escape, allowed.escape_paths))
        addresses = "|".join(map(re.escape, allowed.escape_addresses))
        # A place starts where no path or name goes on, or right after a
        # written `\n`, `\r` or `\t`, which the common scan reads as a space
        # (8273588434).
        starts = r"(?:(?<![\w.\-~/>])|(?<=\\[nrt]))"
        self.homes = re.compile(rf"{starts}(?:{homes})(?![\w.\-~])")
        self.exact = re.compile(
            rf"{starts}(?:{paths})(?!{path})|(?:(?<![\w.])|(?<=\\[nrt]))(?:{addresses})(?!\w|\.\d)"
        )
        self.listing_roots = allowed.escape_listing_roots
        runner_homes = "|".join(map(re.escape, allowed.escape_process_homes))
        self.process_homes = re.compile(rf"{starts}(?:{runner_homes})")
        self.watched_places = allowed.escape_watched_places
        # The platform of the evidence being read, for its process lines.
        self._platform: str | None = None

    def _meta(
        self,
        meta: dict[str, Any],
        manifest: dict[str, Any] | None,
        transcripts: dict[str, dict[str, Any]],
    ) -> None:
        """``bundle.json`` as any bundle's, and `from_bundle`, which a bundle
        built again from another has (#824; 8296150245): the SHA-256 of that
        bundle's `bundle.json`, 64 hex digits. A bundle without it checks as
        before."""
        super()._meta(self._without_source(meta), manifest, transcripts)

    def _without_source(self, meta: dict[str, Any]) -> dict[str, Any]:
        """``meta`` without its `from_bundle`, which is held here."""
        if "from_bundle" not in meta:
            return meta
        meta = dict(meta)
        source = meta.pop("from_bundle")
        if not isinstance(source, str) or not _SHA256_HEX.fullmatch(source):
            self.refuse(BUNDLE, 1, "from_bundle", "schema")
        return meta

    def may_be_absent(self, path: str) -> bool:
        # A raw capture never leaves the machine that ran the round: a
        # path under `_raw/` with no empty, `.` or `..` part.
        parts = path.split("/")
        return path.startswith(RAW) and all(part not in ("", ".", "..") for part in parts)

    def _listing_path(self, file: str, line: int, path: str, value: str) -> str:
        """A listing change's path, its data volume's prefix taken off
        (8276546589, 8276586709): a root of the closed list or under one,
        whose root is then no place of the machine's, or one of the runner's names
        for `bench`'s folders. Anything else, or a path with a `..` part, is
        refused; what is left is scanned like any other text."""
        # Only a macOS attempt's evidence has a listing (8286991494): in any
        # other, no root and no name of `bench`'s folders lets a path by.
        if self._platform == "macos" and not any(
            _DOT_DOT.search(form) for form in (value, unquote(value))
        ):
            if any(value == name or value.startswith(name + "/") for name in _BENCH_FOLDERS):
                return value
            for root in self.listing_roots:
                # The place itself, or anything under it.
                if value == root.rstrip("/") or value.startswith(root):
                    return " " + value[len(root) :]
        self.refuse(file, line, path, "listing-root")
        return value

    def _scan(self, file: str, line: int, value: Any, path: str, suites: Any) -> None:
        if isinstance(value, str):
            # The harness's own places are compared without the data
            # volume's prefix, as the common scan reads them (8276639827).
            value = DATA_VOLUME.sub("", value)
            if _LISTING_PATH.fullmatch(path) and file.endswith("/evidence.json"):
                value = self._listing_path(file, line, path, value)
            if (
                _FILE_PATH.fullmatch(path)
                and file.endswith("/evidence.json")
                and self._platform == "macos"
                and not any(_DOT_DOT.search(form) for form in (value, unquote(value)))
            ):
                # A place of the fixed list, itself or under it, is no place
                # of ours in a macOS round's watched file; what follows it is
                # scanned as any text (8284963998, ruling 2).
                for place in self.watched_places:
                    if value == place or value.startswith(place + "/"):
                        value = " " + value[len(place) :]
                        break
            if (
                _PROCESS_LINE.fullmatch(path)
                and file.endswith("/evidence.json")
                and self._platform == "macos"
                and not any(_DOT_DOT.search(form) for form in (value, unquote(value)))
            ):
                # The hosted runner's home is no place of ours in a macOS
                # round's process line; what follows it is scanned as any
                # text (8284236960).
                value = self.process_homes.sub(" ", value)
            # Fail-safe (8272088466, narrowed in 8272269530): a text with a
            # slash followed by two dots anywhere, as written or percent-decoded
            # once as the common scan reads it, may lead out of a home of
            # `bench`, so none is blanked in it.
            if not any(_DOT_DOT.search(form) for form in (value, unquote(value))):
                value = self.homes.sub(" ", value)
            value = self.exact.sub(" ", value)
        super()._scan(file, line, value, path, suites)

    def run(self) -> list[Refusal]:
        self._read()
        meta = self._whole(BUNDLE)
        record = self._whole(ROUND_FILE)
        fixed = record is not None and record.get("passes") == ["fixed"]
        if record is not None:
            self._value(ROUND_FILE, 1, record, self.allowed.escape["round"])
            for field in _not_fixed(record):
                self.refuse(ROUND_FILE, 1, field, "schema")
        known = {BUNDLE, ROUND_FILE}
        for name in sorted(set(self.found) | self.unreadable):
            place = _ESCAPE_FILE.fullmatch(name)
            if name.startswith(RAW):
                known.add(name)
            if place is None:
                continue
            known.add(name)
            kind = place["file"] or place["calls"]
            if kind in self.allowed.escape_keep_tree:
                # Only callgate and the harness write these in a fixed
                # round (ruling (b)).
                if not fixed:
                    self.refuse(name, 1, "$", "never")
                    continue
                text = self._text(name)
                try:
                    value = _json(text) if text is not None else None
                except ValueError:
                    self.refuse(name, 1, "$", "unreadable")
                    continue
                if text is not None:
                    self._value(name, 1, value, _KEEP_TREE)
            else:
                value = self._whole(name)
                if value is not None:
                    # Set for each file before it is read.
                    self._platform = value.get("platform") if isinstance(value, dict) else None
                    self._value(name, 1, value, self.allowed.escape[kind.removesuffix(".json")])
        for name in self.found:
            if name not in known:
                self.refuse(name, 1, "$", "unknown-file")
        if meta is not None:
            self._meta(meta, record, {})
        return sorted(self.refusals)


def _form_of(bundle: Path) -> str | None:
    """What ``bundle.json`` says of its bundle's form, if it can be read."""
    path = bundle / BUNDLE
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
            return None
    except OSError:
        return None
    return about(bundle).get("form")


def check(
    bundle: Path,
    *,
    no_private_names: bool = False,
    note: Callable[[str], None] = lambda text: None,
) -> tuple[list[Refusal], int]:
    """The refusals of ``bundle``, and how many files it holds."""
    secret = private(no_private_names=no_private_names, note=note)
    if not bundle.is_dir():
        raise PublishError(f"{bundle} is not a directory")
    kind = EscapeCheck if _form_of(bundle) == ESCAPE_FORM else Check
    one = kind(bundle, allowlist.load(), secret)
    refusals = one.run()
    return refusals, len(one.found) + len(one.unreadable)


# --- for `bench report` -------------------------------------------------------------------


def about(directory: Path) -> dict[str, Any]:
    """``bundle.json`` of ``directory``, or nothing when it is a results
    directory."""
    try:
        meta = json.loads((directory / BUNDLE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return meta if isinstance(meta, dict) else {}
