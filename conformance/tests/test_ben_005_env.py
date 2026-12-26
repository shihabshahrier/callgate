"""BEN-005 (#236), criterion 8: ``conformance/env/``, the disposable VM a
run happens in (SPEC.md section 7.4), as the architect's seven points on
#236 ask for it. Only the pure parts are tested here: CI boots no VM, and
the tester's gate run does.

- A pinned base: the Ubuntu 24.04 x86_64 cloud image, by URL and SHA-256.
  An image that does not hash to the pin is refused and removed.
- A disposable run: a dry run prints the QEMU command line and makes
  nothing. That line runs under KVM, with bounded CPU and memory and no
  network. Its only shares are the inputs, read-only, and the results,
  writable.
- Its overlay and scratch files are deleted on every exit: after a run
  that fails, and after a signal. A stand-in plays QEMU.
- Nothing of the host goes in: no home directory, key or token, and no
  host path but the two shares.
- The disk rule: a run refuses to start when the disk left after it would
  be under the 8 GB line, and says the numbers.
- ``conformance/env/README.md`` says how to build and run, and the suite's
  README no longer says the directory "lands with the adapter".
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
import signal
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / "env"
GIB = 1 << 30


def vm():
    from callgate_conformance import vm

    return vm


def stand_in(directory: Path, name: str, body: str) -> Path:
    """An executable Python script ``name`` in ``directory`` running ``body``."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(f"#!{sys.executable}\nimport os, sys, time\n{body}\n")
    path.chmod(0o755)
    return path


# A stand-in for `qemu-img create -f qcow2 -F qcow2 -b <base> <overlay>`: it
# makes the overlay file, as qemu-img does.
QEMU_IMG = """
argv = sys.argv[1:]
with open(os.environ["QEMU_IMG_LOG"], "a") as log:
    log.write(" ".join(argv) + "\\n")
if argv[:1] == ["create"]:
    open(argv[-1], "wb").write(b"overlay")
"""


def inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    """The binaries' directory, the results directory and the provisioned
    image a run takes."""
    binaries = tmp_path / "binaries"
    binaries.mkdir()
    for name in ("callgate", "callgate-worker", "callgate-schema-worker"):
        (binaries / name).write_bytes(b"\x7fELF stand-in")
        (binaries / name).chmod(0o755)
    results = tmp_path / "results"
    results.mkdir()
    image = tmp_path / "provisioned.qcow2"
    image.write_bytes(b"provisioned image")
    return binaries, results, image


def run_command(tmp_path: Path, *extra: str) -> list[str]:
    binaries, results, image = inputs(tmp_path)
    return [
        sys.executable,
        "-m",
        "callgate_conformance.vm",
        "run",
        "--binaries",
        str(binaries),
        "--results",
        str(results),
        "--image",
        str(image),
        *extra,
    ]


def environment(tmp_path: Path, qemu: Path, qemu_img: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", ""),
        "CONFORMANCE_QEMU": str(qemu),
        "CONFORMANCE_QEMU_IMG": str(qemu_img),
        "CONFORMANCE_VM_SCRATCH": str(tmp_path / "scratch"),
        "QEMU_IMG_LOG": str(tmp_path / "qemu-img.log"),
        # The disk the rule reads, so the tests do not depend on the box's.
        "CONFORMANCE_VM_FREE_BYTES": str(100 * GIB),
    }


def scratch_left(tmp_path: Path) -> list[Path]:
    scratch = tmp_path / "scratch"
    return sorted(scratch.rglob("*")) if scratch.exists() else []


# ---- the pinned base ---------------------------------------------------------------------


def test_ben_005_env_the_base_is_pinned_by_url_and_sha256() -> None:
    pin = tomllib.loads((ENV / "image.toml").read_text())["base"]
    assert re.fullmatch(
        r"https://cloud-images\.ubuntu\.com/releases/(noble|24\.04)/release-\d{8}(\.\d+)?/"
        r"ubuntu-24\.04-server-cloudimg-amd64\.img",
        pin["url"],
    ), pin["url"]
    assert re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]), pin["sha256"]
    # The image is fetched, never committed.
    committed = subprocess.run(
        ["git", "ls-files", str(ENV)], capture_output=True, text=True, check=True
    ).stdout.split()
    assert not [p for p in committed if p.endswith((".img", ".qcow2", ".iso", ".raw"))], committed


def test_ben_005_env_an_image_that_does_not_hash_to_the_pin_is_refused(tmp_path: Path) -> None:
    image = tmp_path / "base.img"
    image.write_bytes(b"not the pinned image")
    pinned = hashlib.sha256(b"the pinned image").hexdigest()
    with pytest.raises(vm().Refused) as refused:
        vm().check_image(image, pinned)
    message = str(refused.value)
    assert pinned in message and hashlib.sha256(image.read_bytes()).hexdigest() in message
    vm().check_image(image, hashlib.sha256(b"not the pinned image").hexdigest())


def test_ben_005_env_a_fetched_base_with_the_wrong_hash_is_refused_and_removed(
    tmp_path: Path,
) -> None:
    served = tmp_path / "served.img"
    served.write_bytes(b"a tampered image")
    cache = tmp_path / "cache"
    pin = vm().Pin(url=served.as_uri(), sha256=hashlib.sha256(b"the real image").hexdigest())
    with pytest.raises(vm().Refused):
        vm().fetch_base(pin, cache)
    assert not [p for p in cache.rglob("*") if p.is_file()], "the refused image was kept"
    good = vm().Pin(url=served.as_uri(), sha256=hashlib.sha256(b"a tampered image").hexdigest())
    fetched = vm().fetch_base(good, cache)
    assert fetched.read_bytes() == b"a tampered image"


# ---- a disposable run --------------------------------------------------------------------


def dry_run(tmp_path: Path) -> dict:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(99)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", "sys.exit(99)")
    done = subprocess.run(
        run_command(tmp_path, "--dry-run"),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert not scratch_left(tmp_path), "a dry run made files"
    return json.loads(done.stdout)


def test_ben_005_env_a_dry_run_prints_the_qemu_command_line_and_makes_nothing(
    tmp_path: Path,
) -> None:
    printed = dry_run(tmp_path)
    argv = printed["qemu"]
    assert isinstance(argv, list) and all(isinstance(a, str) for a in argv), argv
    joined = " ".join(argv)
    # Under KVM, bounded, with no network.
    assert ("-accel" in argv and argv[argv.index("-accel") + 1] == "kvm") or (
        "-enable-kvm" in argv
    ), joined
    assert re.fullmatch(r"[1-9]\d*", argv[argv.index("-smp") + 1].split(",")[0]), joined
    assert re.fullmatch(r"[1-9]\d*[MG]?", argv[argv.index("-m") + 1]), joined
    assert "-nic" in argv and argv[argv.index("-nic") + 1] == "none", joined
    assert "-netdev" not in argv and "-net" not in argv, joined
    # The overlay is a fresh file on the provisioned image, not the image.
    overlay = printed["overlay"]
    assert str(tmp_path / "provisioned.qcow2") not in [
        part.split("=", 1)[1] for a in argv for part in a.split(",") if part.startswith("file=")
    ], joined
    assert any(f"file={overlay}" in a for a in argv), joined


def shares(argv: list[str]) -> dict[str, dict[str, str]]:
    """The 9p shares on a QEMU command line, by mount tag: their options."""
    found = {}
    for flag, value in itertools.pairwise(argv):
        if flag in ("-virtfs", "-fsdev"):
            options = dict(p.split("=", 1) if "=" in p else (p, "") for p in value.split(","))
            found[options.get("mount_tag") or options.get("id", "")] = options
    return found


def test_ben_005_env_only_the_results_are_shared_writable(tmp_path: Path) -> None:
    argv = dry_run(tmp_path)["qemu"]
    found = shares(argv)
    writable = {tag: o for tag, o in found.items() if o.get("readonly") not in ("on", "")}
    assert [o["path"] for o in writable.values()] == [str(tmp_path / "results")], found
    readonly = [o for o in found.values() if o.get("readonly") in ("on", "")]
    assert readonly, "the binaries and the suite are not shared read-only"
    host_paths = {o["path"] for o in found.values()}
    home = os.path.expanduser("~")
    for path in host_paths:
        assert path == str(tmp_path / "results") or path.startswith(str(tmp_path / "scratch")), (
            f"a host path other than the results and the run's own inputs: {path}"
        )
        assert not path.startswith(home) or path.startswith(str(tmp_path)), path


def test_ben_005_env_nothing_of_the_host_enters_the_vm(tmp_path: Path) -> None:
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        # Copies what the VM would get, then fails: the run ends.
        "import shutil\n"
        "for a in sys.argv:\n"
        "    for part in a.split(','):\n"
        "        if part.startswith('path=') and 'results' not in part:\n"
        "            shutil.copytree(part[5:], os.environ['SEEN'], dirs_exist_ok=True)\n"
        "        if part.startswith('file=') and part.endswith('.iso'):\n"
        "            shutil.copy(part[5:], os.environ['SEEN'] + '-seed.iso')\n"
        "sys.exit(1)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    seen = tmp_path / "seen"
    secret = "sk-ant-canary-236-0000"
    env = {
        **environment(tmp_path, qemu, qemu_img),
        "SEEN": str(seen),
        "HOME": str(tmp_path / "home"),
        "ANTHROPIC_API_KEY": secret,
        "GH_TOKEN": secret,
    }
    subprocess.run(run_command(tmp_path), env=env, cwd=ROOT, timeout=120, capture_output=True)
    assert seen.is_dir(), "the stand-in saw no inputs"
    names = {p.name for p in seen.rglob("*")}
    assert {"callgate", "callgate-worker", "callgate-schema-worker"} <= names, names
    for path in seen.rglob("*"):
        if path.is_file():
            assert secret.encode() not in path.read_bytes(), path
    seed = Path(str(seen) + "-seed.iso")
    if seed.exists():
        assert secret.encode() not in seed.read_bytes()
        assert str(tmp_path / "home").encode() not in seed.read_bytes()


def test_ben_005_env_the_overlay_is_deleted_after_a_run_that_fails(tmp_path: Path) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(3)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=120,
    )
    assert done.returncode != 0, done.stdout
    made = (tmp_path / "qemu-img.log").read_text() if (tmp_path / "qemu-img.log").exists() else ""
    assert made.startswith("create"), f"the run made no overlay: {done.stderr}"
    assert not scratch_left(tmp_path), f"left behind: {scratch_left(tmp_path)}"


def test_ben_005_env_the_overlay_is_deleted_after_a_signal(tmp_path: Path) -> None:
    started = tmp_path / "qemu-started"
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        f"open({str(started)!r}, 'w').close()\ntime.sleep(60)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    process = subprocess.Popen(
        run_command(tmp_path),
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 30
        while not started.exists():
            assert process.poll() is None, process.communicate()
            assert time.monotonic() < deadline, "the stand-in never started"
            time.sleep(0.05)
        assert scratch_left(tmp_path), "the run made no overlay"
        process.send_signal(signal.SIGTERM)
        process.wait(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    assert process.returncode != 0
    assert not scratch_left(tmp_path), f"left behind: {scratch_left(tmp_path)}"


# ---- the disk rule -----------------------------------------------------------------------


def test_ben_005_env_the_disk_rule_refuses_under_the_8_gb_line_with_its_numbers() -> None:
    with pytest.raises(vm().Refused) as refused:
        vm().check_disk(free_bytes=11 * GIB, need_bytes=4 * GIB)
    message = str(refused.value)
    for number in ("11", "4", "8"):
        assert re.search(rf"\b{number}(\.\d+)? ?G", message), message
    vm().check_disk(free_bytes=13 * GIB, need_bytes=4 * GIB)


def test_ben_005_env_a_run_under_the_disk_line_starts_nothing(tmp_path: Path) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(0)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    env = {**environment(tmp_path, qemu, qemu_img), "CONFORMANCE_VM_FREE_BYTES": str(9 * GIB)}
    done = subprocess.run(
        run_command(tmp_path), capture_output=True, text=True, env=env, cwd=ROOT, timeout=60
    )
    assert done.returncode != 0
    assert "8" in done.stderr and "G" in done.stderr, done.stderr
    assert not scratch_left(tmp_path)


# ---- the README --------------------------------------------------------------------------


def test_ben_005_env_the_readme_says_how_to_build_and_run() -> None:
    readme = (ENV / "README.md").read_text()
    for needle in ("build", "run", "disk", "minutes"):
        assert needle in readme.lower(), needle
    assert "lands with the callgate adapter" not in (ROOT / "README.md").read_text()


# ---- the suite's commit in the VM --------------------------------------------------------


def test_ben_005_env_a_copy_of_the_suite_takes_its_commit_from_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_conformance.adapters import git_commit, suite_commit

    # The VM gets a copy of the suite, no checkout: its commit is the one
    # the host copied it from, given in CONFORMANCE_SUITE_COMMIT.
    copy = tmp_path / "suite"
    copy.mkdir()
    given = "0123456789abcdef0123456789abcdef01234567"
    monkeypatch.setenv("CONFORMANCE_SUITE_COMMIT", given)
    assert suite_commit(copy) == given
    for bad in ("", "HEAD", given[:39], given.upper(), given + "0"):
        monkeypatch.setenv("CONFORMANCE_SUITE_COMMIT", bad)
        assert suite_commit(copy) is None, bad
    # In a checkout, the checkout's HEAD, whatever the variable says.
    monkeypatch.setenv("CONFORMANCE_SUITE_COMMIT", given)
    assert suite_commit(ROOT) == git_commit(ROOT) != given
