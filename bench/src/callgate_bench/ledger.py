"""What each provider key has spent, across rounds (#12, the architect's
ruling of 2026-12-23 on a stop across rounds).

The owner's budget is a total per key, not a figure per round. The totals
are the owner's ruling and live in the repository, in ``bench/rounds/caps.toml``,
keyed by the key's variable name; a change to them is a commit that cites the
owner's words. A round reads the ``caps.toml`` beside its round file.

What each key has spent is a ledger on this machine,
``~/.config/callgate-bench/spent.jsonl`` (directory 0700, file 0600):
append-only JSON lines, one per response, with the time, the round, the
key's variable name (never the key, nor any part of it), the model and the
cost. A line is written and flushed before the next request is sent. A line
that does not parse is an error, never skipped.

A missing ledger is not zero spent: a round with totals refuses to run until
one exists, made empty (``bench ledger init``) or from a results directory
(``bench ledger add --from DIR``, once per round). The ledger is this
machine's; a round run elsewhere is added from its results. The provider's
console stays the outside check.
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


class LedgerError(ValueError):
    """The ledger or the totals cannot be read or written as they must be."""


def ledger_path() -> Path:
    """``~/.config/callgate-bench/spent.jsonl``, beside ``keys.env``."""
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return Path(config) / "callgate-bench" / "spent.jsonl"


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
            raise LedgerError(f"{path}: the total of {key} must be a number >= 0, got {total!r}")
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
    return isinstance(value, int | float) and not isinstance(value, bool) and value == value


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
        """An empty ledger; one that exists is never replaced."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise LedgerError(f"{self.path} exists already; it is never replaced") from None
        os.close(fd)

    def append(self, entries: Iterable[dict[str, Any]]) -> None:
        """Appends ``entries``, then flushes them to disk, before anything
        else is sent. The ledger must exist."""
        self._check_file()
        data = "".join(
            json.dumps(_checked(entry, "a new line"), separators=(",", ":")) + "\n"
            for entry in entries
        ).encode("utf-8")
        if not data:
            return
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as err:
            raise LedgerError(f"cannot write the ledger {self.path}: {err.strerror}") from None

    def charge(self, round_name: str, key: str, model: str, cost_usd: float) -> None:
        self.append(
            [
                {
                    "time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "round": round_name,
                    "key": key,
                    "model": model,
                    "cost_usd": cost_usd,
                }
            ]
        )


def _checked(entry: Any, where: str) -> dict[str, Any]:
    if not isinstance(entry, dict) or set(entry) != set(LINE_KEYS):
        raise LedgerError(f"{where}: a line is an object of {', '.join(LINE_KEYS)}")
    for name in ("time", "round", "model"):
        if not isinstance(entry[name], str) or not entry[name]:
            raise LedgerError(f"{where}: {name} must be a non-empty string")
    if not isinstance(entry["key"], str) or not _KEY_NAME.fullmatch(entry["key"]):
        raise LedgerError(f"{where}: key must be a key variable's name")
    cost = entry["cost_usd"]
    if not _is_number(cost) or cost < 0:
        raise LedgerError(f"{where}: cost_usd must be a number >= 0")
    return entry


def lines_from_results(directory: Path) -> tuple[str, list[dict[str, Any]]]:
    """The round of ``directory`` and one ledger line per record: its start
    time, round, key, model and cost. A record's key is the one its model
    was sent with, as the manifest names it, else its provider's default."""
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
    lines = []
    for record in records:
        model = f"{record['model']['provider']}/{record['model']['id']}"
        key = keys.get(model) or PROVIDERS.get(record["model"]["provider"], (None, None))[1]
        if key is None:
            raise LedgerError(
                f"{directory}: the manifest names no key for {model}, and its provider has no"
                " default"
            )
        lines.append(
            {
                "time": record["started_at"],
                "round": round_name,
                "key": key,
                "model": model,
                "cost_usd": record["efficiency"]["cost_usd"],
            }
        )
    return round_name, lines


def add_from(ledger: Ledger, directory: Path) -> int:
    """Adds ``directory``'s records, making the ledger when there is none;
    a round in the ledger already is refused. How many lines it added."""
    round_name, lines = lines_from_results(directory)
    if ledger.exists():
        if round_name in ledger.rounds():
            raise LedgerError(f"round {round_name!r} is in the ledger already")
    else:
        ledger.init()
    ledger.append(lines)
    return len(lines)


def no_ledger_message(path: Path) -> str:
    return (
        f"there is no ledger of what each key has spent ({path}), and a missing ledger is not"
        " zero spent: make one with `bench ledger init` (nothing spent yet on this machine) or"
        " `bench ledger add --from <results dir>` (a round run before)"
    )
