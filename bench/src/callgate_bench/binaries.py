"""The binaries ``callgate serve`` needs, in one place (#420).

``serve`` runs scripts in ``callgate-worker``; since #372 it compiles and
checks every tool schema in ``callgate-schema-worker``, and it does not start
without them; since EXE-005 (#251) it checks each script with
``callgate-typecheck``, and without it scripts run unchecked (fail open). It
finds each beside the ``callgate`` executable (or at ``CALLGATE_WORKER``,
``CALLGATE_SCHEMA_WORKER`` and ``CALLGATE_TYPECHECK``, which the harnesses
never pass on: they give ``serve`` an environment of their own). So a
harness that runs ``CALLGATE_BIN`` needs the other three beside it, and the
runner, the escape suite and the security suites' attempts take them from
here: a round that ran three would measure another system (#661).
"""

from __future__ import annotations

import hashlib
import itertools
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

# `callgate` first: the one `CALLGATE_BIN` names.
# The same four as `xtask/src/package.rs`'s `BINARIES`, which a test holds.
SERVE_BINARIES = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")

# What builds all four, from the repository's root.
BUILD_LINE = (
    "cargo build --release --locked -p callgate-cli -p callgate-schema"
    " --bin callgate --bin callgate-worker --bin callgate-schema-worker"
    " --bin callgate-typecheck"
)


def beside(callgate: Path) -> dict[str, Path]:
    """Each binary ``serve`` needs, by name, where a harness takes it: the
    file ``callgate`` (``CALLGATE_BIN``) and the others in its directory,
    once its links are followed."""
    directory = Path(callgate).resolve().parent
    return {
        name: Path(callgate) if name == "callgate" else directory / name for name in SERVE_BINARIES
    }


class HeldLink(OSError):
    """A held file that is a link: the round would run whatever it leads to."""


def not_runnable(binaries: dict[str, Path]) -> list[str]:
    """Each of ``binaries`` that is not an executable file, one line each."""
    return [
        f"{path} is not an executable file"
        for path in binaries.values()
        if not path.is_file() or not os.access(path, os.X_OK)
    ]


@dataclass(frozen=True)
class Held:
    """A binary the round holds (ruling 4 of the architect's full review of
    #395): where, its SHA-256 there, and ``"link"`` or ``"copy"``."""

    path: Path
    sha256: str
    how: str


def hold(callgate: Path, directory: Path) -> dict[str, Held]:
    """Each binary ``serve`` needs beside ``callgate``, held for a round in
    ``directory``, which must not exist: hard-linked, so that a rebuild,
    which replaces the original path with a new file, leaves the round the
    bytes it hashed; copied, read and execute only, only when a link cannot
    be made (another filesystem, ``EPERM``). ``directory`` is made 0555 once
    they are in. Each is hashed where it is held, and the round runs it from
    there. A binary named through a link is held as the file it leads to:
    callgate finds its workers beside its resolved executable, so a held
    link would run the originals (item 3 of the architect's second comment
    of the delta read of #395). ``HeldLink`` when one is a link all the
    same."""
    directory.mkdir(parents=True)
    held: dict[str, Held] = {}
    for name, source in beside(callgate).items():
        target = directory / name
        source = source.resolve()
        try:
            os.link(source, target)
            how = "link"
        except OSError:
            shutil.copyfile(source, target)
            target.chmod(0o555)
            how = "copy"
        if target.is_symlink():
            raise HeldLink(f"{name} is held as a link, at {target}: the round would not run it")
        held[name] = Held(target, hashlib.sha256(target.read_bytes()).hexdigest(), how)
    directory.chmod(0o555)
    return held


# What a callgate built with `unmeasured-prompts` says of itself, and no other
# build holds: the words `cargo xtask package` refuses a binary by (#703).
PROMPT_ROUNDS_MARK = b"this is a build for prompt rounds"


def takes_unmeasured_prompts(callgate: Path) -> bool:
    """Whether ``callgate`` was built to run prompt variants that are not
    measured (the cargo feature ``unmeasured-prompts``), which nothing we
    ship is."""
    return PROMPT_ROUNDS_MARK in callgate.read_bytes()


# The build profiles a timed run says it measured (#445).
PROFILES = ("release", "debug")


class ProfileMismatch(ValueError):
    """The binaries ``serve`` runs show different build profiles."""


def profile_of(callgate: Path) -> str | None:
    """The cargo profile ``callgate`` and its workers were built with,
    ``release`` or ``debug``, as the binaries show it (#445); None when they
    do not say. The repository's `dev` profile keeps line tables
    (`debug = "line-tables-only"`), so a debug ELF binary has DWARF
    sections (`.debug_line`) and a release one has none. All three binaries
    are read, and two ELF files that show different profiles are refused
    (``ProfileMismatch``, naming each): a script's time is mostly the
    worker's, so a debug worker beside a release callgate is not a release
    measurement (the ruling on #473). Only when none is ELF (a wrapper
    script, a Mach-O binary) is the profile read from the path:
    `target/release/` or `target/debug/`."""
    shown: dict[str, str] = {}
    for name, path in beside(callgate).items():
        sections = elf_sections(Path(path).resolve())
        if sections is not None:
            debug = any(section.startswith(".debug_") for section in sections)
            shown[name] = "debug" if debug else "release"
    if len(set(shown.values())) > 1:
        raise ProfileMismatch(
            "the binaries serve runs were built differently: "
            + ", ".join(f"{name} shows {profile}" for name, profile in shown.items())
        )
    if shown:
        return next(iter(shown.values()))
    for path in beside(callgate).values():
        parts = Path(path).resolve().parts
        for profile in PROFILES:
            if ("target", profile) in itertools.pairwise(parts):
                return profile
    return None


def run_profile(callgate: Path, given: str | None) -> str | None:
    """The profile a run's manifest records (#445, criterion 3): the one
    it was given (``--callgate-profile``), else what the binaries show."""
    return given or profile_of(callgate)


def elf_sections(path: Path) -> list[str] | None:
    """The section names of the 64-bit little-endian ELF file at ``path``,
    or None when it is not one (or cannot be read)."""
    import struct

    try:
        with open(path, "rb") as file:
            header = file.read(64)
            if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
                return None
            (shoff,) = struct.unpack_from("<Q", header, 0x28)
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", header, 0x3A)
            if shentsize < 64 or not 0 < shnum <= 4096 or shstrndx >= shnum:
                return None
            file.seek(shoff)
            table = file.read(shentsize * shnum)
            if len(table) < shentsize * shnum:
                return None
            entries = [struct.unpack_from("<IIQQQQ", table, i * shentsize) for i in range(shnum)]
            _, _, _, _, names_offset, names_size = entries[shstrndx]
            if names_size > 1 << 20:
                return None
            file.seek(names_offset)
            names = file.read(names_size)
    except OSError:
        return None
    out = []
    for name_offset, *_ in entries:
        end = names.find(b"\0", name_offset)
        if name_offset < len(names) and end != -1:
            out.append(names[name_offset:end].decode("ascii", "replace"))
    return out
