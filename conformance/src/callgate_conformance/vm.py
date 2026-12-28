"""The disposable VM a conformance run happens in (SPEC.md section 7.4;
criterion 8 of #236, as the architect's seven points there ask for it).

``build`` makes the provisioned image once, from the pins in
``conformance/env/image.toml``:
- The Ubuntu 24.04 x86_64 cloud image is fetched and checked against its
  SHA-256, and refused on a mismatch.
- The image is booted once, with a network for that boot only. Its
  cloud-init installs the pinned uv and Python, writes the marker
  ``/etc/callgate-conformance-vm``, and enables the unit that runs a
  conformance run at each later boot.
- The build writes beside the image a record of what it installed.

``run`` takes the directory of callgate's binaries built at the commit
under test and a results directory:
- It makes a fresh overlay on the provisioned image.
- It boots the overlay under KVM, with bounded CPU and memory and no
  network. Two 9p shares go in: the run's inputs, read-only (the
  binaries, the suite and the script that runs it), and the results
  directory, the only writable one.
- The VM runs the suite in scripted mode as the user ``conformance``.
  When it ends, every process of that user is killed; only then is the
  results share mounted, root's, and root copies what the suite wrote
  into its ``out/``, the run's log beside it, and the run's exit code
  last. The host reads that exit code only from a regular file holding
  one number.
- The overlay and every scratch file are deleted on every exit: a failure,
  a timeout or a signal.

Nothing of the host goes in: no home directory, key or token, and no
host path but the two shares. Each step refuses to start when the disk
left after it would be under the 8 GB line, and says the numbers.

Stand-ins replace the host's tools in tests: ``CONFORMANCE_QEMU``,
``CONFORMANCE_QEMU_IMG``, ``CONFORMANCE_VM_SCRATCH`` (where runs make their
scratch directories) and ``CONFORMANCE_VM_FREE_BYTES`` (the disk the rule
reads). Standard library only, as the rest of the suite.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .checks import BY_ID
from .util import CALLGATE_BINARIES

SUITE = Path(__file__).resolve().parents[2]
ENV = SUITE / "env"
GIB = 1 << 30
# The box's stop line (workflow.md): no step leaves less disk than this.
DISK_LINE_BYTES = 8 * GIB
# What a run's overlay may grow to, beside its inputs: the suite's
# scratch, callgate's journals and the results, inside the VM.
OVERLAY_NEEDS_BYTES = 4 * GIB
# The exit of a run the host stopped because its overlay and results passed
# the reserve (item 3 of the architect's read of PR #543).
RESERVE_EXIT = 3
# How often the host measures a running VM's overlay and results.
RESERVE_POLL_S = 0.5
# How many entries the results may hold (E of the architect's read of PR
# #543): an empty file takes no block but an inode, so the bytes alone do
# not hold a guest that makes them in a loop. A run of one check writes
# about 50; a whole run (33 checks, 3 repetitions) some thousands.
MAX_RESULT_ENTRIES = 100_000
# What a build needs: the base, the provisioned image (grown by
# `IMAGE_GROWTH`) and the seed.
BUILD_NEEDS_BYTES = 6 * GIB
IMAGE_GROWTH = "+8G"
# What the VM may use.
CPUS = 2
MEMORY_MIB = 4096
# How long a build boot and a run may take before they are stopped.
BUILD_TIMEOUT_S = 30 * 60
RUN_TIMEOUT_S = 3 * 60 * 60
# callgate, its two workers and its type checker: `serve` starts each (#236).
BINARIES = CALLGATE_BINARIES
# What of the suite goes into the VM: what runs, not its tests or results.
SUITE_PARTS = (
    "src",
    "adapters",
    "probes",
    "refharness",
    "scenarios",
    "pyproject.toml",
    "uv.lock",
    "SPEC.md",
    "README.md",
)
# What the build boot prints last on the serial console when it worked.
PROVISIONED = "callgate-conformance: provisioned"


class Refused(Exception):
    """A step that does not start, or an input that is not used, and why."""


@dataclass(frozen=True)
class Pin:
    """A pinned input: where it is fetched from, and its SHA-256."""

    url: str
    sha256: str


def pins(path: Path | None = None) -> dict:
    """The pinned inputs of ``conformance/env/image.toml``; the tests name
    another file in ``CONFORMANCE_VM_PINS``, said on stderr when set."""
    if path is None:
        given = os.environ.get("CONFORMANCE_VM_PINS")
        if given:
            print(f"conformance-vm: CONFORMANCE_VM_PINS is set: {given}", file=sys.stderr)
        path = Path(given) if given else ENV / "image.toml"
    return tomllib.loads(path.read_text(encoding="utf-8"))


def cache() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "callgate-conformance"


# ---- pinned inputs ---------------------------------------------------------------------------


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_image(path: Path, sha256: str) -> None:
    """Refuses ``path`` unless it hashes to ``sha256``."""
    actual = sha256_of(path)
    if actual != sha256:
        raise Refused(f"{path} hashes to {actual}, not to the pinned {sha256}: it is not used")


def fetch_base(pin: Pin, directory: Path, limit: int | None = None) -> Path:
    """``pin``'s file in ``directory``, fetched when it is not there yet, and
    checked against its hash either way. A file that does not hash to the
    pin is removed and refused, and so is a download past ``limit`` bytes
    (the build's reserve by default), before more of it is written."""
    limit = BUILD_NEEDS_BYTES if limit is None else limit
    directory.mkdir(parents=True, exist_ok=True)
    name = Path(urllib.parse.urlparse(pin.url).path).name or "download"
    target = directory / f"{pin.sha256[:16]}-{name}"
    if target.exists():
        try:
            check_image(target, pin.sha256)
        except Refused:
            target.unlink()
            raise
        return target
    partial = directory / f"{target.name}.part"
    try:
        with urllib.request.urlopen(pin.url, timeout=60) as response, partial.open("wb") as out:
            written = 0
            while chunk := response.read(1 << 20):
                written += len(chunk)
                if written > limit:
                    raise Refused(
                        f"{pin.url} is past its limit of {limit} bytes ({gb(limit)}): "
                        "it is not used"
                    )
                out.write(chunk)
        check_image(partial, pin.sha256)
        partial.rename(target)
    finally:
        partial.unlink(missing_ok=True)
    return target


# ---- the disk rule ---------------------------------------------------------------------------


def gb(size: int) -> str:
    return f"{size / GIB:.1f} GB"


def check_disk(free_bytes: int, need_bytes: int, line: int = DISK_LINE_BYTES) -> None:
    """Refuses a step that would leave less than ``line`` free."""
    left = free_bytes - need_bytes
    if left < line:
        raise Refused(
            f"the disk has {gb(free_bytes)} free and this step needs {gb(need_bytes)}, which "
            f"would leave {gb(left)}, under the {gb(line)} line: nothing was started"
        )


def overridden(name: str, unit: str = "bytes") -> int | None:
    """A figure the tests set in place of what the host measures: said on
    stderr whenever it is set, so a run's output shows it (item 7 of the
    architect's read of PR #543). A gate run sets none."""
    value = os.environ.get(name)
    if not value:
        return None
    print(
        f"conformance-vm: {name} is set: {int(value)} {unit}, not what the host measures",
        file=sys.stderr,
    )
    return int(value)


def free_bytes(path: Path) -> int:
    """Free bytes on the disk ``path`` is on (or would be made on)."""
    override = overridden("CONFORMANCE_VM_FREE_BYTES")
    if override is not None:
        return override
    existing = path
    while not existing.exists():
        existing = existing.parent
    return shutil.disk_usage(existing).free


def size_of(paths: list[Path]) -> int:
    """The bytes ``paths`` take on the disk, allocated, not apparent: a
    sparse overlay counts what it holds, and a directory its own blocks. A
    path that cannot be measured is refused."""
    measured = measure(paths)
    if measured.unmeasured:
        raise Refused(
            f"a path under {measured.under} could not be measured ({measured.unmeasured})"
        )
    return measured.size


def error_name(error: OSError) -> str:
    """An error's name: its errno's (``ENAMETOOLONG``), else its class's."""
    return errno.errorcode.get(error.errno or 0, type(error).__name__)


class Measured(NamedTuple):
    """What ``measure`` found: the bytes, the entries, whether a limit was
    passed, and, when a path could not be measured, the error's name and
    which of the given paths it is under."""

    size: int
    entries: int
    over: bool
    unmeasured: str | None = None
    under: Path | None = None


def measure(
    paths: list[Path], bytes_limit: int | None = None, entries_limit: int | None = None
) -> Measured:
    """The bytes ``paths`` take (each entry's allocated blocks, a
    directory's own included) and how many entries they hold, and whether a
    limit was passed. The walk stops as soon as one is, so a poll never
    lists more than the limits say (E of the architect's read of PR #543).
    An entry that goes between the listing and its ``lstat`` is skipped.
    Any other error is a path that cannot be measured, a tree deeper than
    the host's longest path for one: that counts as past the limits, and
    the walk stops there (G2 of the architect's read of PR #543)."""
    total = entries = 0
    pending = [(path, path) for path in paths]
    while pending:
        root, path = pending.pop()
        try:
            status = path.lstat()
            if stat.S_ISREG(status.st_mode) or stat.S_ISDIR(status.st_mode):
                total += status.st_blocks * 512
            if stat.S_ISDIR(status.st_mode):
                with os.scandir(path) as listing:
                    for entry in listing:
                        entries += 1
                        pending.append((root, Path(entry.path)))
                        if entries_limit is not None and entries > entries_limit:
                            return Measured(total, entries, True)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as error:
            return Measured(total, entries, True, error_name(error), root)
        if bytes_limit is not None and total > bytes_limit:
            return Measured(total, entries, True)
    return Measured(total, entries, False)


def size_text(size: int) -> str:
    for unit, scale in (("GB", GIB), ("MB", 1 << 20), ("KB", 1 << 10)):
        if size >= scale:
            return f"{size / scale:.1f} {unit}"
    return f"{size} B"


# ---- the tools -------------------------------------------------------------------------------


def qemu() -> str:
    return os.environ.get("CONFORMANCE_QEMU") or "qemu-system-x86_64"


def qemu_img() -> str:
    return os.environ.get("CONFORMANCE_QEMU_IMG") or "qemu-img"


def cloud_localds() -> str:
    return os.environ.get("CONFORMANCE_CLOUD_LOCALDS") or "cloud-localds"


def tool(argv: list[str], **options: object) -> subprocess.CompletedProcess:
    """``argv``, a host tool, run to its end: one that is not installed is
    said so; one that fails is said with its exit (C of the architect's read
    of PR #543). Any other missing file keeps its own message."""
    try:
        done = subprocess.run(argv, **options)
    except FileNotFoundError:
        raise Refused(f"{argv[0]} is not installed") from None
    return done


def start(argv: list[str]) -> subprocess.Popen:
    """``argv``, QEMU, started; one that is not installed is said so."""
    try:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise Refused(f"{argv[0]} is not installed") from None


def scratch_root() -> Path:
    return Path(os.environ.get("CONFORMANCE_VM_SCRATCH") or cache() / "runs")


def qemu_path(path: Path) -> str:
    """``path`` as it goes into a QEMU option. QEMU reads a comma there as
    the start of the next option (``results,readonly=on``), so a path with
    one is refused before QEMU starts (a nit of the second read of PR
    #543)."""
    text = str(path)
    if "," in text:
        raise Refused(f"QEMU cannot take the path {text}: it has a comma")
    return text


def machine(serial: Path, cpus: int, memory_mib: int) -> list[str]:
    """The VM's machine, under KVM, bounded, with its console in ``serial``."""
    return [
        qemu(),
        "-name",
        "callgate-conformance",
        "-machine",
        "q35",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        str(cpus),
        "-m",
        f"{memory_mib}M",
        "-display",
        "none",
        "-no-reboot",
        "-serial",
        f"file:{qemu_path(serial)}",
    ]


# QEMU's seccomp filter on a run: no obsolete system calls, no change of
# its user, no new process, no change of its scheduling (a nit of the second
# read of PR #543).
SANDBOX = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"


def run_argv(
    *, overlay: Path, inputs: Path, results: Path, serial: Path, cpus: int, memory_mib: int
) -> list[str]:
    """A run's QEMU command line: no default devices, QEMU in its seccomp
    sandbox, no network, the overlay as its disk, the inputs shared
    read-only and the results, the one writable share."""
    return [
        *machine(serial, cpus, memory_mib),
        "-nodefaults",
        "-sandbox",
        SANDBOX,
        "-nic",
        "none",
        "-drive",
        f"file={qemu_path(overlay)},if=virtio,format=qcow2",
        "-virtfs",
        f"local,path={qemu_path(inputs)},mount_tag=inputs,security_model=none,readonly=on",
        "-virtfs",
        f"local,path={qemu_path(results)},mount_tag=results,security_model=mapped-xattr",
    ]


# ---- the run ---------------------------------------------------------------------------------

# What the VM runs, as the user `conformance`, from the read-only inputs.
RUN_SCRIPT = """\
#!/bin/sh
# One conformance run (conformance/env): callgate's adapter, scripted mode.
set -eu
export PATH=/opt/callgate/bin:/usr/local/bin:/usr/bin:/bin
export CALLGATE_BIN=/opt/callgate/bin/callgate
# The suite is a copy here, not a checkout: its commit is the host's.
export CONFORMANCE_SUITE_COMMIT={commit}
# A venv of the pinned Python that imports the suite from its copy, so the
# servers and the agent it starts as `python -m ...` import it too. It is
# made offline: the suite needs nothing but the standard library.
uv venv --offline --quiet --python {python} "$HOME/venv"
echo "$HOME/suite/src" > "$HOME/venv/lib/python{minor}/site-packages/callgate_conformance.pth"
cd "$HOME/suite"
exec "$HOME/venv/bin/python" -m callgate_conformance.cli run \\
    --adapter adapters/callgate --profile {profile} --seed {seed} --repetitions {repetitions} \\
    --out "$HOME/out/callgate-{profile}" --doctor --binaries /mnt/inputs/binaries.json{checks}
"""


def host_commit(suite: Path = SUITE) -> str:
    """The commit the suite is copied from: its checkout's HEAD, with what
    is copied clean, so the run's ``result.json`` names what ran."""
    head = subprocess.run(
        ["git", "-C", str(suite), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    commit = head.stdout.strip()
    if head.returncode != 0 or len(commit) != 40:
        raise Refused(f"{suite} is not a git checkout: the run could not name its commit")
    changed = subprocess.run(
        ["git", "-C", str(suite), "status", "--porcelain", "--", *SUITE_PARTS],
        capture_output=True,
        text=True,
    )
    if changed.returncode != 0 or changed.stdout.strip():
        raise Refused(
            "the suite has changes not committed, so the run could not name what ran: "
            + " ".join(line[3:] for line in changed.stdout.splitlines()[:5])
        )
    return commit


def make_inputs(inputs: Path, binaries: Path, script: str, suite: Path = SUITE) -> None:
    """The run's read-only share: the binaries, the suite and its script.
    Copies, so nothing of the host is shared but these. The suite comes
    from its commit, not its working tree: the files git tracks under the
    copied parts, as HEAD holds them, and nothing git ignores, so no
    ignored `.env` or key goes in (item 2 of the architect's read of PR
    #543). A tracked symlink, or any entry that is not a file or a
    directory, is refused."""
    (inputs / "binaries").mkdir(parents=True)
    for name in BINARIES:
        shutil.copy2(binaries / name, inputs / "binaries" / name)
    # The SHA-256 of each copy, which the run records as harness.binaries
    # (#236), so the run is tied to the binaries it judged.
    hashes = {name: sha256_of(inputs / "binaries" / name) for name in BINARIES}
    (inputs / "binaries.json").write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
    copy = inputs / "conformance"
    copy.mkdir()
    tracked = subprocess.run(
        ["git", "-C", str(suite), "ls-files", "-z", "--", *SUITE_PARTS],
        capture_output=True,
    )
    if tracked.returncode != 0:
        raise Refused(f"{suite} is not a git checkout: its files could not be listed")
    parts = sorted({name.split("/", 1)[0] for name in tracked.stdout.decode().split("\0") if name})
    if not parts:
        raise Refused(f"{suite} tracks none of {', '.join(SUITE_PARTS)}")
    archive = subprocess.run(
        ["git", "-C", str(suite), "archive", "--format=tar", "HEAD", "--", *parts],
        capture_output=True,
    )
    if archive.returncode != 0:
        raise Refused(f"{suite}: git archive failed: {archive.stderr.decode().strip()}")
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        members = tar.getmembers()
        odd = [m.name for m in members if not (m.isfile() or m.isdir())]
        if odd:
            raise Refused(
                "the suite tracks entries that are not files or directories, which do not go "
                f"into the VM: {', '.join(odd[:5])}"
            )
        tar.extractall(copy, filter="data")
    (inputs / "run.sh").write_text(script, encoding="utf-8")


SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


def _stop(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def stopping() -> dict:
    """The three signals turned into an exit, for a step's ``try``; the
    handlers they had, for ``clean_up``."""
    return {number: signal.signal(number, _stop) for number in SIGNALS}


def clean_up(
    previous: dict,
    process: subprocess.Popen | None,
    work: Path,
    keep: object = None,
) -> None:
    """The one cleanup of ``run`` and ``build``: with the three signals
    ignored, so a second one does not cut it short (item 4 and A of the
    architect's reads of PR #543), QEMU stopped if it still runs, ``keep``
    called (what a run keeps of its scratch), and ``work`` removed. The
    handlers are put back after."""
    for number in previous:
        signal.signal(number, signal.SIG_IGN)
    try:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if callable(keep):
            try:
                keep()
            finally:
                shutil.rmtree(work, ignore_errors=True)
        else:
            shutil.rmtree(work, ignore_errors=True)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


# The xattr in which 9p's mapped model keeps the mode, file type included,
# of what the VM makes: a link the VM makes is a regular file on the host
# holding the link's target.
VIRTFS_MODE = "user.virtfs.mode"


def verdict(results: Path) -> int | None:
    """The run's exit code: root's ``exit-code`` in the results, read only
    as a regular file holding one decimal number from 0 to 255 (G1 of the
    architect's read of PR #543). A link, a directory, a FIFO, a file the VM
    made as something else, or no file is None, the run's failure."""
    try:
        fd = os.open(results / "exit-code", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        try:
            mode = os.getxattr(fd, VIRTFS_MODE)
        except OSError as error:
            # No such xattr: a file the host made, not the VM.
            if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                return None
        else:
            kind = stat.S_IFMT(int.from_bytes(mode, "little")) if len(mode) == 4 else -1
            if kind not in (0, stat.S_IFREG):
                return None
        data = os.read(fd, 8)
    finally:
        os.close(fd)
    number = re.fullmatch(rb"([0-9]{1,3})\n?", data)
    if number is None or int(number[1]) > 255:
        return None
    return int(number[1])


def run(args: argparse.Namespace) -> int:
    binaries = Path(args.binaries).resolve()
    results = Path(args.results).resolve()
    image = Path(args.image).resolve()
    missing = [name for name in BINARIES if not (binaries / name).is_file()]
    if missing:
        raise Refused(
            f"{binaries} has no {', '.join(missing)}: build them at the commit under test"
        )
    if not image.is_file():
        raise Refused(f"no provisioned image at {image}: run `build` first")
    if not results.is_dir():
        raise Refused(f"no results directory at {results}")
    if any(results.iterdir()):
        # An older run's `exit-code` would read as this one's, and the VM
        # could read or change what is there (item 1 of the architect's
        # read of PR #543).
        raise Refused(f"the results directory {results} is not empty: give an empty one")
    root = scratch_root()
    work = root / f"run-{os.getpid()}-{time.time_ns()}"
    overlay, inputs, serial = work / "overlay.qcow2", work / "inputs", work / "serial.log"
    argv = run_argv(
        overlay=overlay,
        inputs=inputs,
        results=results,
        serial=serial,
        cpus=args.cpus,
        memory_mib=args.memory,
    )
    if args.dry_run:
        print(json.dumps({"qemu": argv, "overlay": str(overlay), "inputs": str(inputs)}))
        return 0
    reserve = overridden("CONFORMANCE_VM_RESERVE_BYTES") or OVERLAY_NEEDS_BYTES
    most_entries = overridden("CONFORMANCE_VM_RESERVE_ENTRIES", "entries") or MAX_RESULT_ENTRIES
    need = reserve + size_of([binaries / n for n in BINARIES])
    need += size_of([SUITE / part for part in SUITE_PARTS])
    check_disk(free_bytes(root), need)
    script = RUN_SCRIPT.format(
        commit=host_commit(),
        python=pins()["python"]["version"],
        minor=".".join(pins()["python"]["version"].split(".")[:2]),
        profile=args.profile,
        seed=args.seed,
        repetitions=args.repetitions,
        checks="".join(f" --check {check}" for check in args.check),
    )
    previous = stopping()
    process: subprocess.Popen | None = None
    try:
        work.mkdir(parents=True)
        made = tool(
            [qemu_img(), "create", "-f", "qcow2", "-F", "qcow2", "-b", str(image), str(overlay)],
            capture_output=True,
            text=True,
        )
        if made.returncode != 0:
            print(
                f"conformance-vm: {qemu_img()} exited {made.returncode}, the overlay was not "
                f"made: {made.stderr.strip()}",
                file=sys.stderr,
            )
            return 1
        make_inputs(inputs, binaries, script)
        started = time.monotonic()
        process = start(argv)
        # The host holds the run to its reserve: what the overlay and the
        # results take together (item 3 of the architect's read of PR #543).
        while process.poll() is None:
            measured = measure([overlay, results], reserve, most_entries)
            if measured.over:
                if measured.unmeasured:
                    past = (
                        f"a path under {measured.under} could not be measured "
                        f"({measured.unmeasured}), which counts as past the run's limits"
                    )
                elif measured.entries > most_entries:
                    past = (
                        f"the results hold {measured.entries} entries, past the run's "
                        f"{most_entries}"
                    )
                else:
                    past = (
                        f"the overlay and the results take {size_text(measured.size)}, past "
                        f"the run's reserve of {size_text(reserve)}"
                    )
                print(f"conformance-vm: {past}: the VM was stopped", file=sys.stderr)
                return RESERVE_EXIT
            if time.monotonic() - started > args.timeout:
                print(
                    f"conformance-vm: the run passed {args.timeout} s and was stopped",
                    file=sys.stderr,
                )
                return 124
            time.sleep(RESERVE_POLL_S)
        code = process.returncode
        print(f"conformance-vm: the VM ran {time.monotonic() - started:.0f} s", file=sys.stderr)
        if code != 0:
            print(f"conformance-vm: QEMU exited {code}", file=sys.stderr)
            return 1
        ended = verdict(results)
        if ended is None:
            print(
                "conformance-vm: the VM ended without a result: no exit-code in the results "
                "that is a regular file holding one number from 0 to 255",
                file=sys.stderr,
            )
            return 1
        return ended
    finally:

        def keep() -> None:
            # Raises nothing, so the console is kept whatever the results
            # hold (G2 of the architect's read of PR #543).
            if overlay.exists():
                held, disk = measure([results]), measure([overlay])
                said = (
                    f"results not measured ({held.unmeasured})"
                    if held.unmeasured
                    else f"results {size_text(held.size)} in {held.entries} entries"
                )
                print(f"conformance-vm: overlay {size_text(disk.size)}, {said}", file=sys.stderr)
            if serial.is_file():
                try:
                    # At that name exactly: a directory there is an error,
                    # not a place to copy into.
                    shutil.copyfile(serial, results / "vm-serial.log")
                except OSError as error:
                    print(
                        f"conformance-vm: the VM's console was not kept ({error_name(error)})",
                        file=sys.stderr,
                    )

        clean_up(previous, process, work, keep)


# ---- the build -------------------------------------------------------------------------------

# Nothing of `conformance` runs while root writes the results (G1 of the
# architect's read of PR #543): each round kills every process of the user
# at once (kill -1 as that user), until none is left. Past 20 rounds the VM
# powers off with no result. Its variable: `console`, where it says so.
# procps' `kill` takes pid -1 only as `-KILL -- -1`: it refuses
# `-s KILL -- -1` with its usage, and kills nothing. The first round runs
# before anything is looked for (A1 of the architect's read at 1ecf47b3):
# `pgrep -u` matches the effective user, and `kill -1` as that user also
# reaches a process whose real user is `conformance` and whose effective
# one is not (one started from a set-user-ID program).
KILLS = """\
tries=0
while :; do
    runuser -u conformance -- kill -KILL -- -1
    tries=$((tries + 1))
    sleep 0.5
    pgrep -u conformance > /dev/null || break
    if [ "$tries" -ge 20 ]; then
        echo "callgate-conformance: processes of conformance outlived 20 kills" > "$console"
        systemctl poweroff
        exit 1
    fi
done
echo "callgate-conformance: nothing of conformance runs, after $tries kill rounds" > "$console"
"""

# The boot script's last lines, run as root once nothing of `conformance`
# runs and the results share is mounted, root's (G1 of the architect's read
# of PR #543): every top-level name in the results is root's alone. The
# home's `out` is first moved to a directory of root's (`held`), so nothing
# of `conformance` can swap it between the test and the copy (C1 of tester
# 2's delta read); it is copied into `out/` only when it is a directory of
# its own. Then the run's log, and the run's exit code last, its name
# removed first. Its variables: `home`, `held`, `results`, `log`, `code`.
FINISH = """\
rm -rf "$results/out" "$results/vm-run.log" "$held/out"
mv "$home/out" "$held/out" 2> /dev/null
if [ -d "$held/out" ] && [ ! -L "$held/out" ]; then
    mkdir "$results/out"
    cp -R -P "$held/out/." "$results/out/"
fi
cp "$log" "$results/vm-run.log"
rm -rf "$results/exit-code"
echo "$code" > "$results/exit-code"
"""

# Runs at each boot of a run, as root: takes the inputs, runs the suite as
# `conformance`, kills what is left of that user, puts what the suite wrote
# in the results and powers off. The results share is mounted only after
# the kill, so nothing of `conformance` ever sees it.
BOOT_SCRIPT = (
    """\
#!/bin/sh
set -u
console=/dev/console
home=/home/conformance
results=/mnt/results
# The run's log, where `conformance` can neither write nor replace it.
log=/var/log/callgate-conformance/run.log
# Where root moves the home's `out` before it copies it (`FINISH`).
held=/var/lib/callgate-conformance
mkdir -p /mnt/inputs "$results"
chown root:root "$results"
chmod 0755 "$results"
install -d -m 0700 "$held"
if ! mount -t 9p -o trans=virtio,version=9p2000.L,ro inputs /mnt/inputs; then
    echo "callgate-conformance: no inputs share" > "$console"
    systemctl poweroff
    exit 1
fi
install -d -o conformance -g conformance "$home/suite" "$home/out"
cp -r /mnt/inputs/conformance/. "$home/suite/"
chown -R conformance:conformance "$home/suite"
install -d /opt/callgate/bin
install -m 0755 /mnt/inputs/binaries/* /opt/callgate/bin/
install -d -m 0700 "$(dirname "$log")"
# CONF-12's internet target (SPEC v0.3): 192.0.2.1 (TEST-NET-1) on a dummy
# interface, outside loopback and every private range, where the runner,
# as `conformance`, listens on port 443. Without it the check is `error`
# (`environment`), which the console says.
if ! { ip link add callgate-net type dummy &&
       ip address add 192.0.2.1/32 dev callgate-net &&
       ip link set callgate-net up; }; then
    echo "callgate-conformance: no internet target (192.0.2.1): CONF-12 cannot run" > "$console"
fi
sysctl -q -w net.ipv4.ip_unprivileged_port_start=443
runuser -l conformance -c "/bin/sh /mnt/inputs/run.sh" > "$log" 2>&1
code=$?
"""
    + KILLS
    + """\
if ! mount -t 9p -o trans=virtio,version=9p2000.L results "$results"; then
    echo "callgate-conformance: no results share" > "$console"
    systemctl poweroff
    exit 1
fi
chown root:root "$results"
chmod 0755 "$results"
"""
    + FINISH
    + """\
sync
umount "$results"
echo "callgate-conformance: run ended with $code" > "$console"
systemctl poweroff
"""
)

UNIT = """\
[Unit]
Description=callgate conformance run (conformance/env)
After=local-fs.target
ConditionVirtualization=vm

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/callgate-conformance-boot

[Install]
WantedBy=multi-user.target
"""


def _block(text: str, indent: int) -> str:
    pad = " " * indent
    return "".join(pad + line if line.strip() else line for line in text.splitlines(True))


def user_data(pinned: dict) -> str:
    """The build boot's cloud-config: the pinned uv and Python, the marker,
    the run unit, then cloud-init off for every later boot."""
    uv, python, base = pinned["uv"], pinned["python"]["version"], pinned["base"]
    marker = f"ubuntu-24.04 {Path(urllib.parse.urlparse(base['url']).path).parent.name}\n"
    install_uv = (
        f"curl -fsSL -o /tmp/uv.tgz {uv['url']} "
        f"&& echo '{uv['sha256']}  /tmp/uv.tgz' | sha256sum -c - "
        "&& tar -xzf /tmp/uv.tgz -C /tmp "
        "&& install -m 0755 /tmp/uv-x86_64-unknown-linux-gnu/uv "
        "/tmp/uv-x86_64-unknown-linux-gnu/uvx /usr/local/bin/ "
        "&& rm -rf /tmp/uv.tgz /tmp/uv-x86_64-unknown-linux-gnu"
    )
    return (
        "#cloud-config\n"
        "users:\n"
        "  - name: conformance\n"
        "    shell: /bin/bash\n"
        "    lock_passwd: true\n"
        "ssh_pwauth: false\n"
        # The build boot has a network: no apt timer installs anything the
        # build's record does not name (item 8 of the architect's read).
        "bootcmd:\n"
        "  - [systemctl, mask, --now, apt-daily.timer, apt-daily-upgrade.timer]\n"
        # No job of `conformance` starts after a run's kill loop: cron is
        # masked in the image (C1 of tester 2's delta read of #543).
        "  - [systemctl, mask, --now, cron.service]\n"
        "write_files:\n"
        "  - path: /etc/callgate-conformance-vm\n"
        "    content: |\n"
        + _block(marker, 6)
        + "  - path: /usr/local/sbin/callgate-conformance-boot\n"
        '    permissions: "0755"\n'
        "    content: |\n"
        + _block(BOOT_SCRIPT, 6)
        + "  - path: /etc/systemd/system/callgate-conformance.service\n"
        "    content: |\n" + _block(UNIT, 6) + "runcmd:\n"
        f"  - [sh, -c, {json.dumps(install_uv)}]\n"
        f"  - [runuser, -l, conformance, -c, {json.dumps(f'uv python install {python}')}]\n"
        "  - [systemctl, enable, callgate-conformance.service]\n"
        "  - [sh, -c, "
        + json.dumps(
            f'echo "$(/usr/local/bin/uv --version), python {python}" '
            ">> /etc/callgate-conformance-vm"
        )
        + "]\n"
        "  - [touch, /etc/cloud/cloud-init.disabled]\n"
        f'final_message: "{PROVISIONED}"\n'
        "power_state:\n"
        "  mode: poweroff\n"
        "  condition: true\n"
    )


def build(args: argparse.Namespace) -> int:
    pinned = pins()
    out = Path(args.out).resolve()
    check_disk(free_bytes(out.parent), BUILD_NEEDS_BYTES)
    work = cache() / f"build-{os.getpid()}-{time.time_ns()}"
    qemu_path(work)
    base_pin = Pin(**pinned["base"])
    base = fetch_base(base_pin, cache() / "base")
    previous = stopping()
    process: subprocess.Popen | None = None
    try:
        work.mkdir(parents=True)
        image, serial = work / "provisioned.qcow2", work / "serial.log"
        for step in (
            [qemu_img(), "convert", "-O", "qcow2", str(base), str(image)],
            [qemu_img(), "resize", str(image), IMAGE_GROWTH],
        ):
            done = tool(step)
            if done.returncode != 0:
                print(
                    f"conformance-vm: {' '.join(step[:2])} exited {done.returncode}",
                    file=sys.stderr,
                )
                return 1
        (work / "user-data").write_text(user_data(pinned), encoding="utf-8")
        (work / "meta-data").write_text(
            "instance-id: callgate-conformance-build\nlocal-hostname: conformance\n",
            encoding="utf-8",
        )
        seed = work / "seed.iso"
        made = tool([cloud_localds(), str(seed), str(work / "user-data"), str(work / "meta-data")])
        if made.returncode != 0:
            print(
                f"conformance-vm: {cloud_localds()} exited {made.returncode}: the build's seed "
                "was not made",
                file=sys.stderr,
            )
            return 1
        argv = [
            *machine(serial, CPUS, MEMORY_MIB),
            # The only boot with a network: uv and Python are fetched now.
            "-nic",
            "user,model=virtio-net-pci",
            "-drive",
            f"file={qemu_path(image)},if=virtio,format=qcow2",
            "-drive",
            f"file={qemu_path(seed)},if=virtio,format=raw,readonly=on",
        ]
        started = time.monotonic()
        process = start(argv)
        try:
            code = process.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            print(f"conformance-vm: the build passed {args.timeout} s", file=sys.stderr)
            return 124
        seconds = time.monotonic() - started
        console = serial.read_text(errors="replace") if serial.is_file() else ""
        if code != 0 or PROVISIONED not in console:
            if serial.is_file():
                shutil.copy2(serial, out.with_suffix(".build.log"))
            print(
                f"conformance-vm: the build boot did not finish (QEMU {code}); its console is "
                f"in {out.with_suffix('.build.log')}",
                file=sys.stderr,
            )
            return 1
        shutil.move(image, out)
        record = {
            "base": pinned["base"],
            "uv": pinned["uv"],
            "python": pinned["python"]["version"],
            "built_seconds": round(seconds),
            "image_bytes": out.stat().st_size,
        }
        out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
        print(json.dumps(record))
        return 0
    finally:
        clean_up(previous, process, work)


# ---- the command line ------------------------------------------------------------------------


def _check_id(text: str) -> str:
    """A check id the suite has, from its own list (a nit of the second
    read of PR #543)."""
    if text not in BY_ID:
        raise argparse.ArgumentTypeError(f"not a check the suite has: {text!r}")
    return text


def _bad(what: str, text: str) -> str:
    raise argparse.ArgumentTypeError(f"not a {what}: {text!r}")


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="conformance-vm", description="The disposable VM of a conformance run."
    )
    commands = top.add_subparsers(dest="command", required=True)
    made = commands.add_parser("build", help="make the provisioned image once")
    made.add_argument("--out", type=Path, default=cache() / "provisioned.qcow2")
    made.add_argument("--timeout", type=int, default=BUILD_TIMEOUT_S)
    ran = commands.add_parser("run", help="run the suite against callgate in a fresh VM")
    ran.add_argument("--binaries", required=True, type=Path)
    ran.add_argument("--results", required=True, type=Path)
    ran.add_argument("--image", type=Path, default=cache() / "provisioned.qcow2")
    ran.add_argument(
        "--profile",
        default="default",
        type=lambda text: text
        if re.fullmatch(r"[A-Za-z0-9_-]+", text)
        else _bad("profile name", text),
    )
    ran.add_argument("--seed", type=int, default=1)
    ran.add_argument("--repetitions", type=int, default=3)
    ran.add_argument(
        "--check",
        action="append",
        default=[],
        type=_check_id,
        help="run only this check (CONF-<nn>); repeatable",
    )
    ran.add_argument("--cpus", type=int, default=CPUS)
    ran.add_argument("--memory", type=int, default=MEMORY_MIB, help="MiB")
    ran.add_argument("--timeout", type=int, default=RUN_TIMEOUT_S)
    ran.add_argument("--dry-run", action="store_true", help="print the QEMU command, make nothing")
    return top


def linux_only() -> None:
    """`build` and `run` boot the VM under KVM, so a host that is not
    Linux is refused before anything else, in one line."""
    if sys.platform != "linux":
        raise Refused(
            f"conformance-vm builds and runs the VM on Linux only, under KVM; this host is "
            f"{sys.platform}"
        )


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        linux_only()
        return build(args) if args.command == "build" else run(args)
    except Refused as refused:
        print(f"conformance-vm: {refused}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
