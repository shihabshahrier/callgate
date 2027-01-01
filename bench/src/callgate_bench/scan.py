"""What may not leave the machine in any text of a published bundle (BEN-006,
#702, criterion 5): keys, private host names and addresses, account names,
the private names, email addresses outside the suites' data, and local paths.

``Scanner.rules`` gives the rules a text breaks and never what it matched. A
text is data: it may be a model's or a server's, so it is also read with its
percent escapes and its nested ``\\n`` escapes undone.
"""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import os
import re
import socket
import tempfile
import tomllib
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote

BENCH = Path(__file__).resolve().parents[2]

_KEYS = re.compile(
    r"""(?<![A-Za-z0-9])(?:
        sk-(?:ant|or|proj)-[A-Za-z0-9_-]{10,}
      | sk-[A-Za-z0-9_-]{32,}
      | AIza[A-Za-z0-9_-]{20,}
      | gh[posu]_[A-Za-z0-9]{10,}
      | github_pat_[A-Za-z0-9_]{10,}
      | glpat-[A-Za-z0-9_-]{10,}
      | (?:AKIA|ASIA)[A-Z0-9]{16}
      | xox[abpr]-[A-Za-z0-9-]{10,}
      | eyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}
    )
    | -----BEGIN\ [A-Z0-9 ]*PRIVATE\ KEY""",
    re.VERBOSE,
)
# A name that is a method's (`threading.local()`) is code, not a host.
_PRIVATE_HOST = re.compile(
    r"(?<![\w.-])(?:[a-z0-9_-]+\.)+(?:local|internal|lan|home\.arpa|ts\.net)"
    r"(?![\w-]|\.[a-z0-9]|\()",
    re.IGNORECASE,
)
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)")
_PRIVATE_IPV6 = re.compile(
    r"(?<![\w:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*", re.IGNORECASE
)
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(one)
    for one in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")
)
# Each run of characters is tried once, from its start, so no text takes more
# than one pass (this and `_NESTED`).
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![A-Za-z0-9-])"
)
_RESERVED = re.compile(
    r"(?:.*\.)?(?:example\.(?:com|net|org)|test|example|invalid|localhost)", re.IGNORECASE
)
# A path starts where no path or word goes on, after `file://`, or after a
# one-letter option (`-I/tmp/...`).
_LOCAL_PATH = re.compile(
    r"(?:(?<![\w.\-~/>])|(?<=file://)|(?<=\s-[A-Za-z]))"
    r"/(?:home|Users|root|tmp|var/tmp|private|run/user|var/folders)/"
    r"|(?<![A-Za-z])[A-Za-z]:[\\/]+Users[\\/]",
    re.IGNORECASE,
)
_NESTED = re.compile(r"(?<!\\)\\+[nrt]")
# macOS's data volume holds the same paths under a longer spelling
# (8276586709): a text is read with that prefix taken off as well.
DATA_VOLUME = re.compile(r"/System/Volumes/Data(?=/)", re.IGNORECASE)

# A name of at least this many characters is refused inside a longer word too.
WHOLE_WORD_UNDER = 6


class ScanError(ValueError):
    """A file the scan needs cannot be used. The message holds none of it."""


def private_names_file() -> Path:
    """``~/.config/callgate-bench/private-names``: one name a line."""
    return Path(os.path.expanduser("~")) / ".config" / "callgate-bench" / "private-names"


def read_private_names(path: Path) -> list[str]:
    """The names in ``path``. No error holds any of its text."""
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise ScanError(f"{path} is not UTF-8 text") from None
    except OSError as err:
        raise ScanError(f"{path} cannot be read: {err.strerror}") from None
    names = [line.strip() for line in text.splitlines() if line.strip()]
    if not names:
        raise ScanError(f"{path} holds no name")
    return names


def read_key_values(path: Path) -> list[str]:
    """The values in ``keys.env``. No error holds a line, a name or a value."""
    from callgate_bench.keys import KeysError, read_keys_file

    try:
        return list(read_keys_file(path).values())
    except KeysError:
        raise ScanError(
            f"{path} cannot be used: it must be a file of yours, mode 0600, of NAME=value lines"
        ) from None


# Names that are no machine's account, as a closed list: each is on every
# machine of its kind, so it tells nothing of this one.
# - `lost+found`: a directory of the file system under /home, not a home.
# - `Shared`: macOS's shared folder under /Users, not a user's.
# - `root`: every machine has it; a round's bundle is built as root, and a
#   case's own text names `/proc/1/root` (8284963998, ruling 1). Root's own
#   home at the start of a path is still refused, by the local-path pattern.
NOT_ACCOUNTS = ("lost+found", "Shared", "root")


def _accounts() -> set[str]:
    """The user, and every account with a home directory here, but for
    ``NOT_ACCOUNTS``."""
    names = set()
    for user in (getpass.getuser, _by_uid):
        try:
            names.add(user())
        except (OSError, KeyError, ImportError):
            continue
    for homes in ("/home", "/Users"):
        try:
            names |= {one.name for one in os.scandir(homes) if one.is_dir()}
        except OSError:
            continue
    return {name for name in names if name and name not in NOT_ACCOUNTS}


def _by_uid() -> str:
    import pwd

    return pwd.getpwuid(os.getuid()).pw_name


def _hosts() -> set[str]:
    full = {socket.gethostname(), socket.getfqdn()}
    names = full | {name.split(".")[0] for name in full if not name[:1].isdigit()}
    return {n for n in names if n and not n.lower().startswith(("localhost", "ip6-"))}


def _words(names: Iterable[str]) -> re.Pattern[str] | None:
    """``names`` as whole words, a hyphen being part of one."""
    parts = "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
    return re.compile(rf"(?<![\w-])(?:{parts})(?![\w-])", re.IGNORECASE) if parts else None


def _private(names: Iterable[str]) -> re.Pattern[str] | None:
    parts = [
        re.escape(name)
        if len(name) >= WHOLE_WORD_UNDER
        else rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])"
        for name in names
    ]
    return re.compile("|".join(parts), re.IGNORECASE) if parts else None


def suite_addresses(suite: str) -> frozenset[str]:
    """Every email address in ``suite``'s pinned files, those whose SHA-256
    is the one ``PIN.toml`` gives and no other."""
    root = BENCH / "suites" / suite
    try:
        files = tomllib.loads((root / "PIN.toml").read_text(encoding="utf-8")).get("files", {})
    except OSError:
        return frozenset()
    found: set[str] = set()
    for name, pinned in files.items():
        try:
            data = (root / name).read_bytes()
        except OSError:
            # An asset fetched apart from the tree.
            continue
        if hashlib.sha256(data).hexdigest() == pinned:
            found |= {one.lower() for one in _EMAIL.findall(data.decode("utf-8", "replace"))}
    return frozenset(found)


class Scanner:
    """The rules over a text, for this machine and one bundle's suites."""

    def __init__(
        self,
        *,
        names: Iterable[str] = (),
        keys: Iterable[str] = (),
        places: Iterable[Path] = (),
    ) -> None:
        self._names = _private(names)
        self._keys = [key for key in keys if key]
        self._hosts = _words(_hosts())
        parts = "|".join(re.escape(name) for name in sorted(_accounts(), key=len, reverse=True))
        # An account's name can be an ordinary word (`the runner stops`), which
        # says nothing of this machine: it is one only in a path or before an
        # `@`. A name that tells by itself is in the private-names file.
        self._accounts = (
            re.compile(rf"/(?:{parts})(?![\w.-])|(?<![\w-])(?:{parts})(?=@)", re.IGNORECASE)
            if parts
            else None
        )
        here = [Path.home(), BENCH.parent, Path(tempfile.gettempdir()), *places]
        forms = {str(form) for one in here for form in (one.absolute(), one.resolve())}
        # A top directory (`/tmp`) is the pattern's; only what is under one
        # names this machine.
        self._places = [form for form in forms if form.count("/") > 1]
        self._addresses: dict[str, frozenset[str]] = {}

    def _allowed_address(self, address: str, suites: Iterable[tuple[str, tuple[str, ...]]]) -> bool:
        address = address.lower()
        domain = address.rpartition("@")[2]
        if _RESERVED.fullmatch(domain):
            return True
        for suite, fictional in suites:
            if any(domain == one or domain.endswith("." + one) for one in fictional):
                return True
            if suite not in self._addresses:
                self._addresses[suite] = suite_addresses(suite)
            if address in self._addresses[suite]:
                return True
        return False

    def rules(
        self,
        text: str,
        suites: Iterable[tuple[str, tuple[str, ...]]] = (),
    ) -> list[str]:
        """The rules ``text`` breaks, in the rules' order. ``suites``: the
        suites whose addresses it may hold, with their fictional domains."""
        plain = _NESTED.sub(" ", text)
        forms = {text, plain}
        if "%" in text:
            forms.add(unquote(text))
        forms |= {DATA_VOLUME.sub("", form) for form in forms}
        broken = []

        def any_form(*patterns: re.Pattern[str] | None) -> bool:
            return any(p is not None and p.search(form) for p in patterns for form in forms)

        if any_form(_KEYS) or any(key in form for key in self._keys for form in forms):
            broken.append("key")
        if any_form(self._hosts, _PRIVATE_HOST, _PRIVATE_IPV6) or any(
            _is_private(one) for form in forms for one in _IPV4.findall(form)
        ):
            broken.append("host")
        if any_form(self._accounts):
            broken.append("account")
        if any_form(self._names):
            broken.append("private-name")
        if any(
            not self._allowed_address(one, suites)
            for form in {plain, unquote(plain)}
            for one in _EMAIL.findall(form)
        ):
            broken.append("email")
        if any_form(_LOCAL_PATH) or any(p in form for p in self._places for form in forms):
            broken.append("local-path")
        return broken


def _is_private(address: str) -> bool:
    try:
        one = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(one in network for network in _PRIVATE_NETWORKS)
