"""What each provider key has spent, across rounds (#12, the architect's
ruling of 2026-12-23 on a stop across rounds).

The owner's budget is a total per key, not a figure per round. The totals
are the owner's ruling and live in the repository, in ``bench/rounds/caps.toml``,
keyed by the key's variable name; a change to them is a commit that cites the
owner's words. A round reads the ``caps.toml`` beside its round file.

What each key has spent is a ledger on this machine,
``~/.config/callgate-bench/spent.jsonl`` (directory 0700, file 0600):
append-only JSON lines, one per response, with the time, the round, the
key's variable name (never the key, nor any part of it), the model, the
cost, and (since #481) `entry`: whose cost it is, an attempt's model, judge
or regrade (`attempt_identity`). A line is written and flushed before the
next request is sent. A line that does not parse is an error, never
skipped.

A missing ledger is not zero spent: a round with totals refuses to run until
one exists, made empty (``bench ledger init``) or from a results directory
(``bench ledger add --from DIR``). Each record is counted once, not each
round (#481): ``add --from`` adds the costs of a directory's records that
are not in the ledger yet, known by their round and their `entry`, so a
round run again into a second directory is added in full and a directory
added twice, or one whose run wrote the ledger itself, adds nothing. The
ledger is this machine's; a round run elsewhere is added from its results.
The provider's console stays the outside check.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# The owner's totals, as the repository holds them.
REPOSITORY_CAPS = Path(__file__).resolve().parents[2] / "rounds" / "caps.toml"
# The name of the totals file beside a round file.
CAPS_FILE = "caps.toml"

_KEY_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
LINE_KEYS = ("time", "round", "key", "model", "cost_usd")
# Since #481 a line also says whose cost it is; lines written before have
# no `entry`, and are matched by their five keys.
ENTRY = "entry"


def attempt_identity(
    suite: str,
    task_id: str,
    condition: str,
    provider: str,
    model_id: str,
    repetition: int,
    started_at: str,
) -> str:
    """An attempt as a rerun of its round cannot repeat it (#481): its
    suite, task, condition, model and repetition, and when it started."""
    return f"{suite}/{task_id}/{condition}/{provider}/{model_id}/r{repetition} at {started_at}"


def record_identity(record: dict[str, Any]) -> str:
    """``attempt_identity`` of a result record."""
    model = record["model"]
    return attempt_identity(
        record["suite"],
        record["task_id"],
        record["condition"],
        model["provider"],
        model["id"],
        record["repetition"],
        record["started_at"],
    )


def attempt_identities(records: Iterable[dict[str, Any]]) -> dict[str, str]:
    """Each record's identity by the name of its raw directory, as the
    runner names it, which `regrade.jsonl`'s lines give as `attempt`."""
    from callgate_bench.runner import _raw_name

    out = {}
    for record in records:
        model = record["model"]
        name = _raw_name(
            record["suite"],
            record["task_id"],
            record["condition"],
            model["provider"],
            model["id"],
            f"r{record['repetition']}",
        )
        out[name] = record_identity(record)
    return out


def regrade_identity(identities: dict[str, str], attempt: str, previous: str) -> str:
    """A regrade of attempt ``attempt``: its record's identity (else the
    attempt's own name) and the judge record it moved aside, which is
    each regrade's own (``judge.<n>.json``)."""
    return f"{identities.get(attempt, attempt)} {previous}"


class LedgerError(ValueError):
    """The ledger or the totals cannot be read or written as they must be."""


def ledger_path() -> Path:
    """``~/.config/callgate-bench/spent.jsonl``, beside ``keys.env``, in the
    one place both are: no variable can start a second ledger at zero (M9
    of the review of #450)."""
    from callgate_bench.keys import keys_file

    return keys_file().parent / "spent.jsonl"


class LedgerBusy(LedgerError):
    """Another paid process holds the ledger."""


class Hold:
    """The ledger's lock (M1 of the review of #450): one paid process per
    ledger at a time. Taken before a process's first billed request and held
    until it exits; a second one refuses to start, naming the holder. An
    exclusive, non-blocking ``flock`` on ``spent.lock`` beside the ledger:
    the kernel lets it go when its holder exits, however it exits."""

    def __init__(self, path: Path, who: str) -> None:
        self.path = path
        self.who = who
        self.fd: int | None = None

    def __enter__(self) -> Hold:
        import fcntl

        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            holder = os.pread(fd, 400, 0).decode("utf-8", "replace").strip() or "unknown"
            os.close(fd)
            raise LedgerBusy(
                f"another paid process holds the ledger's lock {self.path} (pid {holder}):"
                " one at a time, so the totals hold"
            ) from None
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"{os.getpid()} {self.who}\n".encode(), 0)
        os.fsync(fd)
        self.fd = fd
        return self

    def __exit__(self, *exc: object) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def read_caps(path: Path) -> dict[str, float]:
    """The totals in ``path``: each key variable's total in USD, >= 0."""
    try:
        table = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise LedgerError(f"cannot read the key totals {path}: {err}") from None
    caps: dict[str, float] = {}
    for key, total in table.items():
        if not _KEY_NAME.fullmatch(key):
            raise LedgerError(f"{path}: {key!r} is not a key variable's name")
        if not _is_number(total) or total < 0:
            raise LedgerError(
                f"{path}: the total of {key} must be a finite number >= 0, got {total!r}"
            )
        caps[key] = float(total)
    return caps


def round_caps(round_file: Path) -> dict[str, float] | None:
    """The totals beside ``round_file``, or None when it has none."""
    path = round_file.parent / CAPS_FILE
    if not path.exists():
        return None
    return read_caps(path)


def loopback(url: str | None) -> bool:
    """Whether ``url``'s host is a loopback literal: ``localhost``, or an
    address in ``127.0.0.0/8`` or ``::1``. Any other host, whatever it is
    called (``localhost.example.net``, ``127.0.0.1.example.net``), is
    billed (the ruling on #450)."""
    import ipaddress
    import urllib.parse

    if url is None:
        return False
    host = urllib.parse.urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def totals_for(round_file: Path, models: Iterable[Any]) -> dict[str, float] | None:
    """The totals a round of ``models`` is held to: the committed
    ``bench/rounds/caps.toml`` when any of them is billed, never anything
    beside the round file nor from a flag or the environment; for a round
    whose every provider is loopback, the ``caps.toml`` beside its round
    file, or None (the ruling on #450)."""
    if any(not loopback(model.base_url) for model in models):
        return read_caps(REPOSITORY_CAPS)
    return round_caps(round_file)


def _is_number(value: Any) -> bool:
    import math

    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


@dataclass
class Ledger:
    path: Path

    @classmethod
    def here(cls) -> Ledger:
        return cls(ledger_path())

    def exists(self) -> bool:
        return self.path.exists()

    def _check_file(self) -> None:
        """A regular file of this user's, 0600, in a 0700 directory: a ledger
        anyone else could edit does not bound spending."""
        try:
            info = os.lstat(self.path)
            folder = os.lstat(self.path.parent)
        except OSError as err:
            raise LedgerError(f"cannot read the ledger {self.path}: {err.strerror}") from None
        if not stat.S_ISREG(info.st_mode):
            raise LedgerError(f"{self.path} is not a regular file")
        for what, meta, mode in ((self.path, info, 0o600), (self.path.parent, folder, 0o700)):
            if meta.st_uid != os.getuid():
                raise LedgerError(f"{what} is not this user's")
            if stat.S_IMODE(meta.st_mode) & 0o077:
                raise LedgerError(
                    f"{what} can be read or written by others; chmod {oct(mode)[2:]} it"
                )

    def lines(self) -> list[dict[str, Any]]:
        """Every line, each checked; a line that does not parse is an error."""
        self._check_file()
        try:
            text = self.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as err:
            raise LedgerError(f"cannot read the ledger {self.path}: {err}") from None
        out = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                raise LedgerError(f"{self.path}: line {number} is not JSON") from None
            out.append(_checked(entry, f"{self.path}: line {number}"))
        return out

    def spent(self) -> dict[str, float]:
        """What each key has spent, by the ledger."""
        totals: dict[str, float] = {}
        for entry in self.lines():
            totals[entry["key"]] = totals.get(entry["key"], 0.0) + entry["cost_usd"]
        return totals

    def rounds(self) -> set[str]:
        return {entry["round"] for entry in self.lines()}

    def init(self) -> None:
        """An empty ledger; one that exists is never replaced. The file and
        its directory are flushed to disk."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            raise LedgerError(f"{self.path} exists already; it is never replaced") from None
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        folder = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def hold(self, who: str) -> Hold:
        """The ledger's lock, for a paid process (M1 of the review of #450)."""
        return Hold(self.path.with_name("spent.lock"), who)

    def round_spent(self, round_name: str, key: str) -> float:
        """What round ``round_name`` has spent on ``key`` by the ledger: where
        its cap starts when it runs again (M2 of the review of #450)."""
        return sum(
            entry["cost_usd"]
            for entry in self.lines()
            if entry["round"] == round_name and entry["key"] == key
        )

    def append(self, entries: Iterable[dict[str, Any]]) -> None:
        """Appends ``entries``, then flushes them to disk, before anything
        else is sent. The ledger must exist, and is never followed through a
        link (``O_NOFOLLOW``); a short write is an error."""
        self._check_file()
        data = "".join(
            json.dumps(_checked(entry, "a new line"), separators=(",", ":")) + "\n"
            for entry in entries
        ).encode("utf-8")
        if not data:
            return
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            try:
                written = os.write(fd, data)
                if written != len(data):
                    raise LedgerError(f"the ledger {self.path} took {written} of {len(data)} bytes")
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as err:
            raise LedgerError(f"cannot write the ledger {self.path}: {err.strerror}") from None

    def charge(
        self, round_name: str, key: str, model: str, cost_usd: float, entry: str | None = None
    ) -> None:
        line: dict[str, Any] = {
            "time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "round": round_name,
            "key": key,
            "model": model,
            "cost_usd": cost_usd,
        }
        if entry is not None:
            line[ENTRY] = entry
        self.append([line])


def _checked(entry: Any, where: str) -> dict[str, Any]:
    if not isinstance(entry, dict) or set(entry) - {ENTRY} != set(LINE_KEYS):
        raise LedgerError(
            f"{where}: a line is an object of {', '.join(LINE_KEYS)}, and {ENTRY} since #481"
        )
    if ENTRY in entry and (not isinstance(entry[ENTRY], str) or not entry[ENTRY]):
        raise LedgerError(f"{where}: {ENTRY} must be a non-empty string")
    for name in ("time", "round", "model"):
        if not isinstance(entry[name], str) or not entry[name]:
            raise LedgerError(f"{where}: {name} must be a non-empty string")
    if not isinstance(entry["key"], str) or not _KEY_NAME.fullmatch(entry["key"]):
        raise LedgerError(f"{where}: key must be a key variable's name")
    cost = entry["cost_usd"]
    if not _is_number(cost) or cost < 0:
        raise LedgerError(f"{where}: cost_usd must be a number >= 0")
    return entry


def lines_from_results(directory: Path) -> tuple[str, int, list[dict[str, Any]]]:
    """The round of ``directory``, how many records it holds, and a ledger
    line for each cost they had: each record's model cost and its judge's,
    and each regrade's, at the record's start time (or the regrade's own,
    where its line has one), each with its `entry` (#481). A record's key
    is the one its model was sent with, as the manifest names it, else its
    provider's default. A cost of 0 has no line: nothing was spent, and a
    run writes none for it."""
    from callgate_bench.config import PROVIDERS
    from callgate_bench.report import ReportError, read_records

    try:
        records = read_records(directory)
    except ReportError as err:
        raise LedgerError(str(err)) from None
    if not records:
        raise LedgerError(f"{directory} holds no records")
    names = {record["round"] for record in records}
    if len(names) != 1:
        raise LedgerError(f"{directory} holds the records of {len(names)} rounds")
    (round_name,) = names
    keys: dict[str, str] = {}
    try:
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {}
    for model in manifest.get("models", []) if isinstance(manifest, dict) else []:
        if isinstance(model, dict) and isinstance(model.get("key"), str):
            keys[f"{model.get('provider')}/{model.get('id')}"] = model["key"]
    judge = manifest.get("judge") if isinstance(manifest, dict) else None

    def key_of(provider: str, model: str) -> str:
        key = keys.get(model) or PROVIDERS.get(provider, (None, None))[1]
        if key is None:
            raise LedgerError(
                f"{directory}: the manifest names no key for {model}, and its provider has no"
                " default"
            )
        return key

    def judge_line(time: str, cost: float, entry: str) -> dict[str, Any]:
        if not isinstance(judge, dict) or not isinstance(judge.get("provider"), str):
            raise LedgerError(f"{directory}: a judge's cost, and the manifest names no judge")
        model = f"{judge['provider']}/{judge.get('id')}"
        key = judge.get("key") if isinstance(judge.get("key"), str) else None
        return {
            "time": time,
            "round": round_name,
            "key": key or key_of(judge["provider"], model),
            "model": model,
            "cost_usd": cost,
            ENTRY: entry,
        }

    lines = []
    for record in records:
        model = f"{record['model']['provider']}/{record['model']['id']}"
        identity = record_identity(record)
        span = _span(record)
        cost = record["efficiency"]["cost_usd"]
        if cost:
            lines.append(
                {
                    "time": record["started_at"],
                    "round": round_name,
                    "key": key_of(record["model"]["provider"], model),
                    "model": model,
                    "cost_usd": cost,
                    ENTRY: f"model {identity}",
                    SPAN: span,
                }
            )
        # The judge's cost is the attempt's too, on the judge's key (M3 of
        # the review of #450).
        judged = record["efficiency"].get("judge_cost_usd")
        if judged:
            lines.append(
                {**judge_line(record["started_at"], judged, f"judge {identity}"), SPAN: span}
            )
    # And what each regrade spent judging again: known by the attempt it
    # judged and the judge record it moved aside (`previous`), each
    # regrade's own.
    identities = attempt_identities(records)
    regrades = directory / "regrade.jsonl"
    if regrades.exists():
        for number, text in enumerate(regrades.read_text(encoding="utf-8").splitlines(), 1):
            if not text.strip():
                continue
            try:
                entry = json.loads(text)
            except ValueError:
                raise LedgerError(f"{regrades}: line {number} is not JSON") from None
            cost = entry.get("cost_usd") if isinstance(entry, dict) else None
            if not _is_number(cost) or cost < 0:
                raise LedgerError(f"{regrades}: line {number} has no cost_usd >= 0")
            attempt, previous = entry.get("attempt"), entry.get("previous")
            # A regrade's cost is known by the attempt it judged and the
            # judge record it moved aside; a line naming neither cannot be
            # counted once (the architect's read of #484).
            if not isinstance(attempt, str) or not isinstance(previous, str):
                raise LedgerError(
                    f"{regrades}: line {number} names no attempt or no previous judge record,"
                    " so its cost cannot be counted once"
                )
            if cost:
                lines.append(
                    judge_line(
                        str(entry.get("time") or records[-1]["started_at"]),
                        cost,
                        f"regrade {regrade_identity(identities, attempt, previous)}",
                    )
                )
    return round_name, len(records), lines


# A line's span while it is matched (`add_from`), never written.
SPAN = "_span"
# How far a ledger line's time may lie outside its attempt's span and
# still be its: the record's start is cut to the millisecond.
SPAN_SLACK_MS = 2
# How far the old lines of a record may sum from its cost and still hold
# it: the rounding of each line's cost (the ruling 8042999380).
ROUNDING_USD = 1e-9


def _span(record: dict[str, Any]) -> tuple[float, float] | None:
    """When ``record``'s costs were written: from its start to its start
    plus its latency and its judge's time, in milliseconds since the epoch;
    None when its start or latency is not there."""
    start = _ms(record.get("started_at"))
    efficiency = record.get("efficiency") or {}
    latency = efficiency.get("latency_ms")
    if start is None or not _is_number(latency):
        return None
    judge = efficiency.get("judge_ms") if _is_number(efficiency.get("judge_ms")) else 0
    return start - SPAN_SLACK_MS, start + latency + judge + SPAN_SLACK_MS


def _ms(time: Any) -> float | None:
    """An RFC 3339 UTC time (a record's, or a ledger line's) in milliseconds."""
    if not isinstance(time, str):
        return None
    try:
        return datetime.fromisoformat(time.replace("Z", "+00:00")).timestamp() * 1000
    except ValueError:
        return None


def pending(ledger: Ledger, directory: Path) -> tuple[str, int, list[dict[str, Any]], list[str]]:
    """What ``add_from`` would add of ``directory``: its round, its record
    count, the new lines, and a note for each record whose cost is added
    although old lines may hold some of it (#481; the ruling 8042999380).
    A cost is held, in this order: by a line of its round with its
    `entry`; by a line with no `entry` with the same round, key, model,
    time and cost (as today's `add --from` writes them); or by the lines
    with no `entry` a run wrote itself, one per response, each paired with
    the one record of its round, key and model whose span holds its time
    (the latest-started, where spans meet), when they sum to its cost
    within the rounding. Any doubt adds, never skips: the ledger may read
    more than was spent, never less."""
    round_name, count, lines = lines_from_results(directory)
    held = ledger.lines() if ledger.exists() else []
    known = {(line["round"], line[ENTRY]) for line in held if ENTRY in line}
    old = [line for line in held if ENTRY not in line]
    free = [True] * len(old)
    five: dict[tuple[Any, ...], list[int]] = {}
    for index, line in enumerate(old):
        key = (line["round"], line["key"], line["model"], line["time"], line["cost_usd"])
        five.setdefault(key, []).append(index)
    left = []
    for line in lines:
        if (line["round"], line[ENTRY]) in known:
            continue
        key = (line["round"], line["key"], line["model"], line["time"], line["cost_usd"])
        match = next((i for i in five.get(key, []) if free[i]), None)
        if match is not None:
            free[match] = False
            continue
        left.append(line)
    # The span match, on the old lines left.
    owned: dict[int, list[int]] = {}
    for index, old_line in enumerate(old):
        if not free[index]:
            continue
        time = _ms(old_line["time"])
        if time is None:
            continue
        holders = [
            (span[0], number)
            for number, line in enumerate(left)
            if (span := line.get(SPAN)) is not None
            and (line["round"], line["key"], line["model"])
            == (old_line["round"], old_line["key"], old_line["model"])
            and span[0] <= time <= span[1]
        ]
        if holders:
            owned.setdefault(max(holders)[1], []).append(index)
    new, notes = [], []
    for number, line in enumerate(left):
        mine = owned.get(number, [])
        summed = sum(old[i]["cost_usd"] for i in mine)
        if mine and abs(summed - line["cost_usd"]) <= ROUNDING_USD * max(1, len(mine)):
            for i in mine:
                free[i] = False
            continue
        if mine:
            notes.append(
                f"{line[ENTRY]}: its old lines sum to ${summed:.6f} and its cost is"
                f" ${line['cost_usd']:.6f}, so its whole cost is added"
            )
        new.append({name: value for name, value in line.items() if name != SPAN})
    return round_name, count, new, notes


def add_from(
    ledger: Ledger, directory: Path, *, check: bool = False
) -> tuple[list[dict[str, Any]], list[str]]:
    """Adds the costs of ``directory``'s records that the ledger does not
    hold yet (`pending`), making the ledger when there is none; the lines
    added and the notes on doubt. With ``check``, writes nothing and gives
    what it would add. Adding nothing is refused, naming how many records
    the directory has and its round."""
    with ledger.hold(f"bench ledger add --from {directory}"):
        round_name, count, new, notes = pending(ledger, directory)
        if not new:
            raise LedgerError(
                f"nothing to add: every cost of the {count} records of {directory} (round"
                f" {round_name!r}) is in the ledger already"
            )
        if not check:
            if not ledger.exists():
                ledger.init()
            ledger.append(new)
    return new, notes


def no_ledger_message(path: Path) -> str:
    return (
        f"there is no ledger of what each key has spent ({path}), and a missing ledger is not"
        " zero spent: make one with `bench ledger init` (nothing spent yet on this machine) or"
        " `bench ledger add --from <results dir>` (a round run before)"
    )
