"""Provider keys for real runs (BEN-001, #142).

A model's key is the variable its config names (``key``, or the provider's
default: ``ANTHROPIC_API_KEY`` for ``anthropic``), read from the environment
or, when the environment does not set it, from
``~/.config/callgate-bench/keys.env``. The environment wins.

``keys.env`` holds ``NAME=value`` lines, blank lines and ``#`` comments. There
is no quoting, no ``export`` and no ``$`` expansion: anything else is an error
that names the line by its number and never shows it. The file must be a
regular file (not a link) owned by the user, with no permission for group or
others (``chmod 600``); otherwise it is refused, whatever it holds.

A key is never printed, logged, written to a result or passed on a command
line: it goes only into its provider's request header.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from callgate_bench.config import Model

_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
# A key is printable ASCII with no space, quote, backslash or `$`.
_VALUE = re.compile(r"[!#%&(-\[\]-~]+")


class KeysError(ValueError):
    """A key is missing, or ``keys.env`` cannot be used. The message holds no key."""


class Key:
    """A provider key. Its ``repr`` and ``str`` never show it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        """The key, for its provider's request header only."""
        return self._value

    def __repr__(self) -> str:
        return "Key(<hidden>)"

    __str__ = __repr__


def keys_file() -> Path:
    """Where ``keys.env`` is: ``~/.config/callgate-bench/keys.env``."""
    return Path(os.path.expanduser("~")) / ".config" / "callgate-bench" / "keys.env"


def read_keys_file(path: Path) -> dict[str, str]:
    """The variables ``path`` sets; none when it does not exist."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError as err:
        raise KeysError(f"{path}: cannot read keys.env: {err.strerror}") from None
    if stat.S_ISLNK(before.st_mode):
        raise KeysError(
            f"{path}: keys.env is a symbolic link; it must be a regular file of yours (chmod 600)"
        )
    if not stat.S_ISREG(before.st_mode):
        raise KeysError(f"{path}: keys.env is not a regular file")
    _check_owner_and_mode(path, before)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as err:
        raise KeysError(f"{path}: cannot read keys.env: {err.strerror}") from None
    with os.fdopen(fd, "rb") as file:
        # The file read is the one checked: it was not swapped in between.
        opened = os.fstat(file.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise KeysError(f"{path}: keys.env changed while it was read; try again")
        _check_owner_and_mode(path, opened)
        data = file.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise KeysError(f"{path}: keys.env is larger than 1 MiB")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise KeysError(f"{path}: keys.env is not UTF-8 text") from None
    found: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        name, equals, value = line.partition("=")
        if not equals or not _NAME.fullmatch(name):
            raise KeysError(
                f"{path}: line {number} is not NAME=value (a variable name in capitals,"
                " `=`, the value; no `export`)"
            )
        if not _VALUE.fullmatch(value):
            raise KeysError(
                f"{path}: line {number}: the value of {name} has a character a key cannot"
                " have (a space, a quote, a backslash or `$`: keys.env has no quoting or"
                " expansion)"
            )
        if name in found:
            raise KeysError(f"{path}: line {number} sets {name} a second time")
        found[name] = value
    return found


def _check_owner_and_mode(path: Path, status: os.stat_result) -> None:
    if hasattr(os, "getuid") and status.st_uid != os.getuid():
        raise KeysError(f"{path}: keys.env belongs to another user; it must be yours")
    mode = stat.S_IMODE(status.st_mode)
    if mode & 0o077:
        raise KeysError(
            f"{path}: keys.env has mode {mode:04o}, so others may read it; it must be 0600"
            f" (chmod 600 {path})"
        )


class Keys:
    """The keys a round's models need, from the environment and ``keys.env``."""

    def __init__(self, environment: Mapping[str, str], path: Path | None = None) -> None:
        self._environment = environment
        self._path = path or keys_file()
        self._file = read_keys_file(self._path)

    def for_model(self, model: Model) -> Key:
        """The key of ``model``, or ``KeysError`` naming the variable it needs."""
        name = model.key
        if name is None:
            raise KeysError(f"{model}: no key variable is known for provider {model.provider!r}")
        value = self._environment.get(name) or self._file.get(name)
        if not value:
            raise KeysError(
                f"{model}: no key: set {name} in the environment or in {self._path}"
                " (NAME=value, mode 0600)"
            )
        if not _VALUE.fullmatch(value):
            raise KeysError(
                f"{model}: the value of {name} has a character a key cannot have (a space,"
                " a quote, a backslash or `$`)"
            )
        return Key(value)
