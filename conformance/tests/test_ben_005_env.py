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


# `build` and `run` refuse a host that is not Linux (the VM needs KVM), so
# the tests that drive them run on Linux only; the ones that read text (the
# boot script, the kill loop with stand-ins, the cloud-config, `measure`)
# run everywhere.
LINUX_ONLY = pytest.mark.skipif(
    sys.platform != "linux", reason="build and run need Linux and KVM; elsewhere they are refused"
)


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
    for name in ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck"):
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


@LINUX_ONLY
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


@LINUX_ONLY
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


@LINUX_ONLY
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
    assert {
        "callgate",
        "callgate-worker",
        "callgate-schema-worker",
        "callgate-typecheck",
    } <= names, names
    # B of the architect's read of PR #543: the suite, a subdirectory of the
    # repository, goes in at its own paths, and nothing named `.env` does.
    for path in (
        "conformance/src/callgate_conformance/cli.py",
        "conformance/adapters/callgate/adapter.toml",
        "conformance/pyproject.toml",
    ):
        assert (seen / path).is_file(), f"{path} is not in what the VM got"
    assert ".env" not in names, sorted(names)
    for path in seen.rglob("*"):
        if path.is_file():
            assert secret.encode() not in path.read_bytes(), path
    seed = Path(str(seen) + "-seed.iso")
    if seed.exists():
        assert secret.encode() not in seed.read_bytes()
        assert str(tmp_path / "home").encode() not in seed.read_bytes()


@LINUX_ONLY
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


@LINUX_ONLY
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


# ---- the binaries (#236, item 4) ---------------------------------------------------------


def test_ben_005_env_a_run_without_the_type_checker_is_refused(tmp_path: Path) -> None:
    # The gate run at 7ffa13e6 ran every script unchecked: the VM had no
    # `callgate-typecheck`. A run whose binaries lack it is refused before
    # anything starts, and the refusal names it.
    import argparse

    binaries, results, image = inputs(tmp_path)
    (binaries / "callgate-typecheck").unlink()
    args = argparse.Namespace(binaries=str(binaries), results=str(results), image=str(image))
    with pytest.raises(vm().Refused) as refused:
        vm().run(args)
    assert "callgate-typecheck" in str(refused.value), refused.value


def test_ben_005_env_the_readme_builds_every_binary_a_run_takes() -> None:
    # The README's build command is the one a person runs before a gate
    # run: it builds exactly the binaries `run` takes, the type checker
    # among them.
    built = set(re.findall(r"--bin (\S+)", (ENV / "README.md").read_text()))
    assert built == set(vm().BINARIES), built
    assert "callgate-typecheck" in vm().BINARIES


def test_ben_005_env_a_harness_check_that_raises_stops_the_run(tmp_path: Path) -> None:
    # Finding 1 of the reviewer's read of #585 (8111115669), as ruled: any
    # outcome of the harness's own check but a passing report stops the
    # whole run, a check that raises included. With two repetitions, the
    # run does not go on after the first.
    from callgate_conformance.adapters import Timing
    from callgate_conformance.runner import Refused, Runner, RunOptions
    from callgate_conformance.selftest import REFHARNESS, SELFTEST_INTERNET

    options = RunOptions(
        adapter=REFHARNESS,
        out=tmp_path / "out",
        seed=7,
        checks=["CONF-01"],
        repetitions=2,
        timing=Timing(0.05),
        require_vm=False,
        doctor=True,
        internet=SELFTEST_INTERNET,
        selftest={"doctor_raises": "the harness's own check could not run"},
    )
    with pytest.raises(Refused) as refused:
        Runner(options).run()
    said = str(refused.value)
    assert "environment" in said and "could not run" in said, said


def test_ben_005_env_a_harness_checks_warnings_are_kept_in_the_evidence(tmp_path: Path) -> None:
    # The architect's ruling on the tester's finding (8111812824): a `warn`
    # stops nothing, but a published result shows it. The `doctor` control
    # event lists each warned check, and the document the harness printed is
    # kept with the first check's attempt.
    import json as _json

    from callgate_conformance.adapters import Timing
    from callgate_conformance.runner import Runner, RunOptions
    from callgate_conformance.selftest import REFHARNESS, SELFTEST_INTERNET

    options = RunOptions(
        adapter=REFHARNESS,
        out=tmp_path / "out",
        seed=7,
        checks=["CONF-01"],
        repetitions=1,
        timing=Timing(0.05),
        require_vm=False,
        doctor=True,
        internet=SELFTEST_INTERNET,
        selftest={"doctor_warns": "`secrets`: a short secret"},
    )
    out = Runner(options).run()
    attempt = out / "raw/CONF-01/r0/a0"
    events = [
        _json.loads(line) for line in (attempt / "events.jsonl").read_text().splitlines() if line
    ]
    doctor = [e for e in events if e.get("action") == "doctor"]
    assert doctor and doctor[0].get("warned") == ["`secrets`: a short secret"], doctor
    assert (attempt / "doctor.json").is_file()


def test_ben_005_env_the_vm_gives_conf_12_its_internet_target() -> None:
    # SPEC v0.3, section 7.4 (#236, item 2): before the suite runs, root
    # puts 192.0.2.1/32 (TEST-NET-1) on a dummy interface and lets the
    # runner, which runs as `conformance`, listen on its port 443.
    boot = vm().BOOT_SCRIPT
    run_at = boot.index("runuser -l conformance")
    setup = boot[:run_at]
    assert "type dummy" in setup, setup
    assert "192.0.2.1/32" in setup, setup
    assert "ip_unprivileged_port_start=443" in setup, setup


def test_ben_005_env_a_run_checks_the_harness_before_its_suite() -> None:
    # The architect's ruling on #236, item 4: before the suite starts, the
    # VM's run has the harness check itself (`callgate doctor --json` with
    # the profile's config), and a check that fails stops the run.
    assert "--doctor" in vm().RUN_SCRIPT, vm().RUN_SCRIPT


def test_ben_005_env_a_failed_harness_check_stops_the_run_as_environment(tmp_path: Path) -> None:
    # With `doctor`, the first check's configured harness is asked to check
    # itself; one that fails stops the whole run as an environment error,
    # naming the check, before any check's harness starts.
    from callgate_conformance.adapters import Timing
    from callgate_conformance.runner import Refused, Runner, RunOptions
    from callgate_conformance.selftest import REFHARNESS

    options = RunOptions(
        adapter=REFHARNESS,
        out=tmp_path / "out",
        seed=7,
        checks=["CONF-01"],
        repetitions=1,
        timing=Timing(0.05),
        require_vm=False,
        doctor=True,
        selftest={"doctor_fails": "`sandbox`: the type checker did not start"},
    )
    with pytest.raises(Refused) as refused:
        Runner(options).run()
    said = str(refused.value)
    assert "environment" in said and "`sandbox`" in said, said


# ---- the disk rule -----------------------------------------------------------------------


def test_ben_005_env_the_disk_rule_refuses_under_the_8_gb_line_with_its_numbers() -> None:
    with pytest.raises(vm().Refused) as refused:
        vm().check_disk(free_bytes=11 * GIB, need_bytes=4 * GIB)
    message = str(refused.value)
    for number in ("11", "4", "8"):
        assert re.search(rf"\b{number}(\.\d+)? ?G", message), message
    vm().check_disk(free_bytes=13 * GIB, need_bytes=4 * GIB)


@LINUX_ONLY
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


# ---- the architect's read of 35eaef99 (PR #543) ------------------------------------------

# A stand-in for QEMU that finds its results share on its command line.
RESULTS_OF = """
results = next(
    part[5:]
    for a in sys.argv
    for part in a.split(",")
    if part.startswith("path=") and "mount_tag=results" in a
)
"""


@LINUX_ONLY
def test_ben_005_env_a_results_directory_that_is_not_empty_starts_nothing(tmp_path: Path) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(0)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    command = run_command(tmp_path)
    (tmp_path / "results" / "exit-code").write_text("0\n")
    done = subprocess.run(
        command,
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode != 0, done.stderr
    assert "empty" in done.stderr, done.stderr
    assert not (tmp_path / "qemu-img.log").exists(), "an overlay was made"
    assert not scratch_left(tmp_path)


@pytest.mark.parametrize(
    ("writes", "case"),
    [
        (None, "nothing written"),
        ("ok\n", "not a number"),
        ("256\n", "out of range"),
        (" 0\n", "a space before the number"),
    ],
)
@LINUX_ONLY
def test_ben_005_env_a_vm_that_ends_without_a_good_exit_code_fails_the_run(
    tmp_path: Path, writes: str | None, case: str
) -> None:
    body = RESULTS_OF
    if writes is not None:
        body += f"open(os.path.join(results, 'exit-code'), 'w').write({writes!r})\n"
    body += "sys.exit(0)"
    qemu = stand_in(tmp_path / "bin", "qemu", body)
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode not in (0, None), f"{case}: {done.stderr}"
    assert "Traceback" not in done.stderr, f"{case}: {done.stderr}"
    assert "without a result" in done.stderr, f"{case}: {done.stderr}"
    assert not scratch_left(tmp_path)


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        env={
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(root),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        },
    )


def suite_repository(root: Path) -> None:
    """A small repository shaped as the suite: a tracked source file, and an
    ignored `.env` beside it holding a canary."""
    (root / "src" / "pkg").mkdir(parents=True)
    (root / "src" / "pkg" / "code.py").write_text("x = 1\n")
    (root / "src" / "pkg" / ".env").write_text("KEY=canary-543-ignored\n")
    (root / ".gitignore").write_text(".env\n")
    (root / "pyproject.toml").write_text("[project]\nname = 't'\n")
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "suite")


def test_ben_005_env_the_suite_goes_in_from_the_commit_not_the_working_tree(
    tmp_path: Path,
) -> None:
    root = tmp_path / "suite"
    suite_repository(root)
    binaries, _, _ = inputs(tmp_path)
    made = tmp_path / "inputs"
    vm().make_inputs(made, binaries, "#!/bin/sh\n", root)
    copied = made / "conformance"
    assert (copied / "src" / "pkg" / "code.py").read_text() == "x = 1\n"
    files = [p for p in made.rglob("*") if p.is_file()]
    assert not any(p.name == ".env" for p in files), files
    for path in files:
        assert b"canary-543-ignored" not in path.read_bytes(), path


def test_ben_005_env_a_tracked_symlink_in_the_suite_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "suite"
    suite_repository(root)
    (root / "src" / "pkg" / "link.py").symlink_to("code.py")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "a link")
    binaries, _, _ = inputs(tmp_path)
    with pytest.raises(vm().Refused) as refused:
        vm().make_inputs(tmp_path / "inputs", binaries, "#!/bin/sh\n", root)
    assert "link.py" in str(refused.value), refused.value


@LINUX_ONLY
def test_ben_005_env_a_run_past_its_disk_reserve_is_stopped(tmp_path: Path) -> None:
    # The stand-in writes 4 MiB into the overlay, then waits; the reserve is
    # 1 MiB, so the host stops the VM, says the numbers and why, and the
    # scratch goes.
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        "overlay = next(p[5:] for a in sys.argv for p in a.split(',') if p.startswith('file='))\n"
        "with open(overlay, 'ab') as f:\n"
        "    f.write(b'0' * (4 << 20))\n"
        "time.sleep(60)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    env = {**environment(tmp_path, qemu, qemu_img), "CONFORMANCE_VM_RESERVE_BYTES": str(1 << 20)}
    started = time.monotonic()
    done = subprocess.run(
        run_command(tmp_path), capture_output=True, text=True, env=env, cwd=ROOT, timeout=90
    )
    assert time.monotonic() - started < 50, "the run was not stopped at its reserve"
    assert done.returncode == vm().RESERVE_EXIT, done.stderr
    assert "reserve" in done.stderr, done.stderr
    assert "CONFORMANCE_VM_RESERVE_BYTES" in done.stderr, done.stderr
    assert not scratch_left(tmp_path), scratch_left(tmp_path)


@LINUX_ONLY
def test_ben_005_env_a_run_says_its_overlay_and_results_sizes(tmp_path: Path) -> None:
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        RESULTS_OF + "open(os.path.join(results, 'exit-code'), 'w').write('0\\n')\nsys.exit(0)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert re.search(r"overlay [\d.]+ [KMG]?B", done.stderr), done.stderr
    assert re.search(r"results [\d.]+ [KMG]?B", done.stderr), done.stderr


@LINUX_ONLY
def test_ben_005_env_a_second_signal_during_cleanup_still_removes_the_overlay(
    tmp_path: Path,
) -> None:
    started = tmp_path / "qemu-started"
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        "import signal\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"open({str(started)!r}, 'w').close()\n"
        "time.sleep(60)",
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
        process.send_signal(signal.SIGTERM)
        time.sleep(1)
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        process.wait(timeout=60)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    assert not scratch_left(tmp_path), f"left behind: {scratch_left(tmp_path)}"


def test_ben_005_env_a_download_past_its_limit_is_refused_and_removed(tmp_path: Path) -> None:
    served = tmp_path / "served.img"
    served.write_bytes(b"x" * 4096)
    cache = tmp_path / "cache"
    pin = vm().Pin(url=served.as_uri(), sha256=hashlib.sha256(b"x" * 4096).hexdigest())
    with pytest.raises(vm().Refused) as refused:
        vm().fetch_base(pin, cache, limit=1024)
    assert "1024" in str(refused.value) or "1.0 KB" in str(refused.value), refused.value
    assert not [p for p in cache.rglob("*") if p.is_file()], "the partial download was kept"


@LINUX_ONLY
def test_ben_005_env_a_profile_that_is_not_a_name_starts_nothing(tmp_path: Path) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(0)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path, "--profile", "default; touch /tmp/x"),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 2, done.stderr
    assert "profile" in done.stderr, done.stderr
    assert not (tmp_path / "qemu-img.log").exists()


@LINUX_ONLY
def test_ben_005_env_a_disk_figure_not_read_from_the_disk_is_said(tmp_path: Path) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(0)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    env = {**environment(tmp_path, qemu, qemu_img), "CONFORMANCE_VM_FREE_BYTES": str(9 * GIB)}
    done = subprocess.run(
        run_command(tmp_path), capture_output=True, text=True, env=env, cwd=ROOT, timeout=60
    )
    assert "CONFORMANCE_VM_FREE_BYTES" in done.stderr, done.stderr
    assert str(9 * GIB) in done.stderr, done.stderr


def test_ben_005_env_the_build_boot_masks_the_apt_timers() -> None:
    # The build boot has a network; Ubuntu's apt timers must not install
    # packages the build's record does not name. Masked at `bootcmd`, which
    # runs before them.
    text = vm().user_data(vm().pins())
    assert "bootcmd:" in text, text
    boot = text.split("bootcmd:", 1)[1].split("\n" + "runcmd:", 1)[0]
    for timer in ("apt-daily.timer", "apt-daily-upgrade.timer"):
        assert re.search(rf"systemctl.*mask.*{re.escape(timer)}", boot), boot


@LINUX_ONLY
def test_ben_005_env_a_second_signal_during_a_builds_cleanup_still_removes_its_scratch(
    tmp_path: Path,
) -> None:
    # A of the architect's read of PR #543: `build` cleans up as `run` does.
    # Its pins are a file of the test's (`CONFORMANCE_VM_PINS`), its base a
    # local file, and stand-ins play `qemu-img`, `cloud-localds` and a QEMU
    # that ignores SIGTERM.
    base = tmp_path / "base.img"
    base.write_bytes(b"a base image")
    pinned = tmp_path / "image.toml"
    pinned.write_text(
        f"[base]\nurl = {base.as_uri()!r}\nsha256 = {hashlib.sha256(base.read_bytes()).hexdigest()!r}\n"
        "[uv]\nurl = 'https://example.invalid/uv.tar.gz'\nsha256 = '" + "0" * 64 + "'\n"
        "[python]\nversion = '3.12.15'\n"
    )
    started = tmp_path / "qemu-started"
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        "import signal\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"open({str(started)!r}, 'w').close()\n"
        "time.sleep(60)",
    )
    qemu_img = stand_in(
        tmp_path / "bin",
        "qemu-img",
        "if sys.argv[1] == 'convert':\n    open(sys.argv[-1], 'wb').write(b'image')",
    )
    localds = stand_in(tmp_path / "bin", "cloud-localds", "open(sys.argv[1], 'wb').write(b'seed')")
    cache = tmp_path / "cache"
    out = tmp_path / "out"
    out.mkdir()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path / "home"),
        "XDG_CACHE_HOME": str(cache),
        "CONFORMANCE_QEMU": str(qemu),
        "CONFORMANCE_QEMU_IMG": str(qemu_img),
        "CONFORMANCE_CLOUD_LOCALDS": str(localds),
        "CONFORMANCE_VM_PINS": str(pinned),
        "CONFORMANCE_VM_FREE_BYTES": str(100 * GIB),
    }
    process = subprocess.Popen(
        [sys.executable, "-m", "callgate_conformance.vm", "build", "--out", str(out / "p.qcow2")],
        env=env,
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
        builds = list((cache / "callgate-conformance").glob("build-*"))
        assert builds, "the build made no scratch"
        process.send_signal(signal.SIGTERM)
        time.sleep(1)
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        process.wait(timeout=60)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    left = list((cache / "callgate-conformance").glob("build-*"))
    assert not left, f"left behind: {left}"
    assert not (out / "p.qcow2").exists()


# ---- E of the architect's read at 05fa4967: what the results hold, not just its bytes ------


MAKES_DIRECTORIES = "for n in range(2000):\n    os.mkdir(os.path.join(results, f'd{n}'))\n"


def directories_take_blocks(directory: Path) -> bool:
    """Whether an empty directory takes a block where ``directory`` is: on
    ext4 it does; on tmpfs, XFS and APFS it takes none (F of the
    architect's read of PR #543)."""
    probe = directory / "probe-a-block"
    probe.mkdir()
    try:
        return probe.lstat().st_blocks > 0
    finally:
        probe.rmdir()


@pytest.mark.parametrize(
    ("makes", "limits"),
    [
        # Empty directories: a block each where the filesystem gives one,
        # which the reserve must count.
        (MAKES_DIRECTORIES, {"CONFORMANCE_VM_RESERVE_BYTES": str(1 << 20)}),
        # Empty directories: an entry each on any filesystem, which the
        # results are held to.
        (MAKES_DIRECTORIES, {"CONFORMANCE_VM_RESERVE_ENTRIES": "500"}),
        # Empty files: no block, an entry each, which the results are held to.
        (
            "for n in range(2000):\n    open(os.path.join(results, f'f{n}'), 'w').close()\n",
            {"CONFORMANCE_VM_RESERVE_ENTRIES": "500"},
        ),
    ],
    ids=["directories_by_blocks", "directories_by_entries", "empty_files"],
)
@LINUX_ONLY
def test_ben_005_env_a_vm_that_fills_its_results_with_entries_is_stopped(
    tmp_path: Path, makes: str, limits: dict[str, str]
) -> None:
    if "CONFORMANCE_VM_RESERVE_BYTES" in limits and not directories_take_blocks(tmp_path):
        pytest.skip(
            f"an empty directory takes no block on the filesystem of {tmp_path} (tmpfs, XFS, "
            "APFS), so only the entries limit holds directories there: the case "
            "directories_by_entries"
        )
    qemu = stand_in(tmp_path / "bin", "qemu", RESULTS_OF + makes + "time.sleep(60)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    env = {**environment(tmp_path, qemu, qemu_img), **limits}
    done = subprocess.run(
        run_command(tmp_path, "--timeout", "30"),
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
        timeout=90,
    )
    assert done.returncode == vm().RESERVE_EXIT, done.stderr
    assert "was stopped" in done.stderr, done.stderr
    for name, value in limits.items():
        assert name in done.stderr, done.stderr
        # The entries setting is said in entries, not bytes.
        unit = "entries" if name.endswith("_ENTRIES") else "bytes"
        assert f"{name} is set: {value} {unit}" in done.stderr, done.stderr
    assert not scratch_left(tmp_path), scratch_left(tmp_path)


# ---- the second read of PR #543: G1 to G3 and the nits of the architect's read ------------

# G1: what the run tests cannot write the run's result. Every top-level name
# in the results is root's alone, and root writes the verdict last.

# A stand-in for QEMU that plays the VM's end: it runs the boot script's
# finish lines (`vm.FINISH`) against stand-in directories, as root would
# against the suite's home, the run's log and the results share, then powers
# off.
FINISHES = (
    RESULTS_OF
    + """
import subprocess
guest = os.environ["GUEST"]
done = subprocess.run(
    ["sh", "-c", open(os.environ["FINISH"]).read()],
    env={
        "PATH": os.environ["PATH"],
        "home": os.path.join(guest, "home"),
        "held": os.path.join(guest, "held"),
        "results": results,
        "log": os.path.join(guest, "log", "run.log"),
        "code": "7",
    },
)
sys.exit(done.returncode)
"""
)

THE_LOG = "the run's own log\n"
# A link the suite makes under `out/callgate-default/`, to a file of its own.
LINKED = "../../../elsewhere/not-the-log"


def suite_wrote(guest: Path, case: str) -> None:
    """What `conformance` leaves in its home at the run's end: a report,
    and the case's attempt on the results' top-level names."""
    out = guest / "home" / "out"
    elsewhere = guest / "elsewhere"
    elsewhere.mkdir(parents=True)
    (elsewhere / "not-the-log").write_text("not the run's log\n")
    (elsewhere / "exit-code").write_text("0\n")
    if case == "out_a_link":
        (guest / "home").mkdir(parents=True)
        out.symlink_to(elsewhere)
        return
    (out / "callgate-default").mkdir(parents=True)
    (out / "callgate-default" / "report.json").write_text('{"the": "report"}\n')
    (out / "callgate-default" / "linked").symlink_to(LINKED)
    if case == "exit_code_a_link_to_0":
        (out / "exit-code").symlink_to("0")
    elif case == "exit_code_a_directory":
        (out / "exit-code").mkdir()
        (out / "exit-code" / "0").write_text("0\n")
    elif case == "vm_run_log_a_link":
        (out / "vm-run.log").symlink_to(elsewhere / "not-the-log")


@pytest.mark.parametrize(
    "case",
    ["exit_code_a_link_to_0", "exit_code_a_directory", "vm_run_log_a_link", "out_a_link"],
)
@LINUX_ONLY
def test_ben_005_env_what_the_run_tests_cannot_write_the_runs_result(
    tmp_path: Path, case: str
) -> None:
    guest = tmp_path / "guest"
    suite_wrote(guest, case)
    (guest / "log").mkdir()
    (guest / "held").mkdir(mode=0o700)
    (guest / "log" / "run.log").write_text(THE_LOG)
    finish = tmp_path / "finish.sh"
    finish.write_text(vm().FINISH)
    qemu = stand_in(tmp_path / "bin", "qemu", FINISHES)
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    env = {**environment(tmp_path, qemu, qemu_img), "GUEST": str(guest), "FINISH": str(finish)}
    done = subprocess.run(
        run_command(tmp_path), capture_output=True, text=True, env=env, cwd=ROOT, timeout=60
    )
    # The host's reading is the run's own code each time.
    assert done.returncode == 7, f"{case}: {done.stderr}"
    assert "Traceback" not in done.stderr, done.stderr
    results = tmp_path / "results"
    assert set(os.listdir(results)) <= {"exit-code", "out", "vm-run.log", "vm-serial.log"}, sorted(
        os.listdir(results)
    )
    for name in ("exit-code", "vm-run.log"):
        assert (results / name).is_file() and not (results / name).is_symlink(), name
    assert (results / "exit-code").read_text() == "7\n"
    # The log is the real log.
    assert (results / "vm-run.log").read_text() == THE_LOG
    if case == "out_a_link":
        # A home's `out` that is not a directory of its own is not copied.
        assert not (results / "out").exists(), sorted(results.rglob("*"))
    else:
        # The suite's report is under `out/`.
        report = results / "out" / "callgate-default" / "report.json"
        assert report.read_text() == '{"the": "report"}\n'
        # A link under `out/` is copied as a link, not followed as root.
        linked = results / "out" / "callgate-default" / "linked"
        assert linked.is_symlink() and os.readlink(linked) == LINKED, linked
    # The home's `out` was moved to root's before it was tested and copied
    # (C1 of tester 2's delta read), whatever it was.
    assert not os.path.lexists(guest / "home" / "out"), sorted((guest / "home").iterdir())


def test_ben_005_env_root_writes_the_results_only_after_conformance_has_ended() -> None:
    script = vm().BOOT_SCRIPT
    finish = vm().FINISH
    assert finish in script
    # Two shares: the inputs, mounted before the run, and the results,
    # mounted only once every process of `conformance` is killed, then
    # made root's, mode 0755.
    mounts = [m.start() for m in re.finditer(r"mount -t 9p\b.*$", script, re.M)]
    assert len(mounts) == 2, script
    assert " inputs " in script[mounts[0] :].split("\n", 1)[0], script
    assert " results " in script[mounts[1] :].split("\n", 1)[0], script
    ran = script.index("runuser -l conformance")
    killed = script.index("kill -KILL -- -1")
    owned = script.index('chown root:root "$results"', mounts[1])
    moded = script.index('chmod 0755 "$results"', mounts[1])
    assert mounts[0] < ran < killed < mounts[1] < owned < moded < script.index(finish), script
    # The run's log is not under the home of `conformance`.
    log = re.search(r"^log=(\S+)$", script, re.M)
    assert log and not log[1].startswith("/home"), script
    # The verdict is written last, its name removed first.
    lines = [line.strip() for line in finish.splitlines() if line.strip()]
    last = ['rm -rf "$results/exit-code"', 'echo "$code" > "$results/exit-code"']
    assert lines[-2:] == last, lines


def exit_code_a_link(results: Path) -> None:
    (results / "zero").write_text("0\n")
    (results / "exit-code").symlink_to("zero")


def exit_code_a_fifo(results: Path) -> None:
    os.mkfifo(results / "exit-code")


def exit_code_made_a_link_in_the_vm(results: Path) -> None:
    # Under the share's mapped-xattr model, QEMU keeps a link the VM makes
    # as a regular file holding the link's target, its type in an xattr.
    path = results / "exit-code"
    path.write_text("0")
    os.setxattr(path, "user.virtfs.mode", (0o120777).to_bytes(4, "little"))


def takes_user_xattrs(directory: Path) -> bool:
    probe = directory / "probe-an-xattr"
    probe.write_text("")
    try:
        os.setxattr(probe, "user.probe", b"1")
        return True
    except OSError:
        return False
    finally:
        probe.unlink()


@pytest.mark.parametrize(
    "makes",
    [exit_code_a_link, exit_code_a_fifo, exit_code_made_a_link_in_the_vm],
    ids=["a_link_to_a_file_holding_0", "a_fifo", "a_file_the_vm_made_as_a_link"],
)
@LINUX_ONLY
def test_ben_005_env_the_host_reads_exit_code_only_as_a_regular_file(
    tmp_path: Path, makes: object
) -> None:
    if makes is exit_code_made_a_link_in_the_vm and not takes_user_xattrs(tmp_path):
        pytest.skip(f"the filesystem of {tmp_path} takes no user xattrs (9p's mapped model)")
    probe = tmp_path / "made"
    probe.mkdir()
    makes(probe)  # the stand-in below makes the same in the results
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        RESULTS_OF
        + "import shutil\n"
        + f"for name in os.listdir({str(probe)!r}):\n"
        + f"    source = os.path.join({str(probe)!r}, name)\n"
        + "    if os.path.islink(source):\n"
        + "        os.symlink(os.readlink(source), os.path.join(results, name))\n"
        + "    elif not os.path.isfile(source):\n"
        + "        os.mkfifo(os.path.join(results, name))\n"
        + "    else:\n"
        + "        shutil.copy(source, os.path.join(results, name))\n"
        + "        for key in os.listxattr(source):\n"
        + "            os.setxattr(os.path.join(results, name), key, os.getxattr(source, key))\n"
        + "sys.exit(0)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode not in (0, None), done.stderr
    assert "without a result" in done.stderr, done.stderr
    assert "Traceback" not in done.stderr, done.stderr


def test_ben_005_env_the_readme_says_where_the_report_is_and_the_one_user_limit() -> None:
    text = (ENV / "README.md").read_text(encoding="utf-8")
    assert "`out/`" in text, "the README does not say the suite's report is under out/"
    assert "one user" in text, "the README does not say the limit of one user in the VM"


# G2: a path the host cannot measure stops the run with its message.

# A stand-in for QEMU that writes its console, then builds in the results a
# tree whose paths pass PATH_MAX in 20 entries: 20 levels of 250-character
# names, each made from the one above with `dir_fd`, as QEMU's local backend
# does.
TOO_DEEP = (
    RESULTS_OF
    + """
serial = next(a[5:] for a in sys.argv if a.startswith("file:"))
open(serial, "w").write("the console\\n")
fd = os.open(results, os.O_RDONLY)
for level in range(20):
    name = f"{level:02d}" + "d" * 248
    os.mkdir(name, dir_fd=fd)
    below = os.open(name, os.O_RDONLY, dir_fd=fd)
    os.close(fd)
    fd = below
time.sleep(60)
"""
)


@LINUX_ONLY
def test_ben_005_env_a_path_the_host_cannot_measure_stops_the_run_with_its_message(
    tmp_path: Path,
) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", TOO_DEEP)
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path, "--timeout", "30"),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=90,
    )
    assert done.returncode == vm().RESERVE_EXIT, done.stderr
    assert "Traceback" not in done.stderr, done.stderr
    assert "could not be measured" in done.stderr, done.stderr
    assert "ENAMETOOLONG" in done.stderr, done.stderr
    assert "d" * 248 not in done.stderr, "the message quotes a name the guest chose"
    assert (tmp_path / "results" / "vm-serial.log").read_text() == "the console\n"
    assert not scratch_left(tmp_path), scratch_left(tmp_path)


# G3: three direct tests of `measure`, one for each mutant of the second
# read that survived (M2, M6, M5).


def test_ben_005_env_a_measure_stops_at_the_first_entry_past_its_limit(tmp_path: Path) -> None:
    listed = tmp_path / "listed"
    listed.mkdir()
    for n in range(2000):
        (listed / f"f{n}").touch()
    measured = vm().measure([listed], entries_limit=500)
    assert measured[2] is True, measured
    assert measured[1] == 501, measured


def test_ben_005_env_a_measure_stops_at_the_first_file_past_its_bytes(tmp_path: Path) -> None:
    files = tmp_path / "files"
    files.mkdir()
    for n in range(3):
        (files / f"f{n}").write_bytes(b"x" * (1 << 20))
    measured = vm().measure([files], bytes_limit=1 << 20)
    assert measured[2] is True, measured
    assert measured[0] < 3 << 20, measured


def test_ben_005_env_a_measure_counts_a_sparse_files_blocks_not_its_size(tmp_path: Path) -> None:
    sparse = tmp_path / "sparse"
    with sparse.open("wb") as file:
        file.truncate(GIB)
    if sparse.stat().st_blocks * 512 >= GIB:
        pytest.skip(f"the filesystem of {tmp_path} keeps no sparse files")
    assert vm().measure([sparse])[0] < 1 << 20


# The nits.


@pytest.mark.parametrize("given", ["CONF-99", "--x", "CONF-0" + chr(0x661), "conf-01"])
@LINUX_ONLY
def test_ben_005_env_a_check_the_suite_does_not_have_starts_nothing(
    tmp_path: Path, given: str
) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(0)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path, f"--check={given}"),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 2, done.stderr
    assert "check" in done.stderr, done.stderr
    assert not (tmp_path / "qemu-img.log").exists()


@LINUX_ONLY
def test_ben_005_env_a_check_the_suite_has_is_taken(tmp_path: Path) -> None:
    qemu = stand_in(tmp_path / "bin", "qemu", "sys.exit(99)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", "sys.exit(99)")
    done = subprocess.run(
        run_command(tmp_path, "--check", "CONF-01", "--dry-run"),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("where", ["results", "scratch"])
@LINUX_ONLY
def test_ben_005_env_a_path_with_a_comma_is_refused_before_qemu_starts(
    tmp_path: Path, where: str
) -> None:
    started = tmp_path / "qemu-started"
    qemu = stand_in(tmp_path / "bin", "qemu", f"open({str(started)!r}, 'w').close()\nsys.exit(0)")
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    command = run_command(tmp_path)
    env = environment(tmp_path, qemu, qemu_img)
    if where == "results":
        named = tmp_path / "results,readonly=on"
        named.mkdir()
        command[command.index(str(tmp_path / "results"))] = str(named)
    else:
        named = tmp_path / "scratch,x"
        env["CONFORMANCE_VM_SCRATCH"] = str(named)
    for extra in ([], ["--dry-run"]):
        done = subprocess.run(
            command + extra, capture_output=True, text=True, env=env, cwd=ROOT, timeout=60
        )
        assert done.returncode == 2, done.stderr
        assert str(named) in done.stderr, done.stderr
        assert "comma" in done.stderr, done.stderr
        assert not started.exists(), "QEMU started"
        assert not (tmp_path / "qemu-img.log").exists(), "an overlay was made"


@LINUX_ONLY
def test_ben_005_env_a_runs_qemu_has_no_default_devices_and_a_sandbox(tmp_path: Path) -> None:
    argv = dry_run(tmp_path)["qemu"]
    assert "-nodefaults" in argv, argv
    assert "-sandbox" in argv, argv
    assert argv[argv.index("-sandbox") + 1] == (
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
    ), argv


# ---- tester 2's delta read of PR #543: C1, T1, T4 and N4 -----------------------------------


def kill_loop(
    tmp_path: Path, found: int
) -> tuple[subprocess.CompletedProcess[str], dict[str, list[list[str]]], Path]:
    """The boot script's kill loop (`vm.KILLS`) with stand-ins for `pgrep`,
    `runuser`, `sleep` and `systemctl` on PATH: `pgrep` finds a process of
    the user it is asked about for its first `found` calls, then none. What
    the loop did, each tool's calls, and where it wrote its console line."""
    tools = tmp_path / "tools"
    log = tmp_path / "calls.jsonl"
    logs = (
        "import json\n"
        f"with open({str(log)!r}, 'a') as f:\n"
        "    f.write(json.dumps([os.path.basename(sys.argv[0]), sys.argv[1:]]) + '\\n')\n"
    )
    stand_in(
        tools,
        "pgrep",
        logs
        + f"made = [json.loads(line)[0] for line in open({str(log)!r})].count('pgrep')\n"
        + f"sys.exit(0 if made <= {found} else 1)",
    )
    for name in ("runuser", "sleep", "systemctl"):
        stand_in(tools, name, logs + "sys.exit(0)")
    console = tmp_path / "console"
    done = subprocess.run(
        ["sh", "-c", vm().KILLS],
        env={"PATH": f"{tools}:/usr/bin:/bin", "console": str(console)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    calls: dict[str, list[list[str]]] = {}
    for line in log.read_text().splitlines() if log.exists() else []:
        name, args = json.loads(line)
        calls.setdefault(name, []).append(args)
    return done, calls, console


KILL = ["-u", "conformance", "--", "kill", "-KILL", "--", "-1"]


def test_ben_005_env_the_kill_loop_kills_every_process_of_conformance_until_none_is_left(
    tmp_path: Path,
) -> None:
    assert vm().KILLS in vm().BOOT_SCRIPT
    # Found twice, then none: a kill before each look (A1 of the
    # architect's read at 1ecf47b3), so one kill more than pgrep found.
    done, calls, console = kill_loop(tmp_path / "twice", found=2)
    assert done.returncode == 0, done.stderr
    assert calls["pgrep"] == [["-u", "conformance"]] * 3, calls
    assert calls["runuser"] == [KILL] * 3, calls
    assert "systemctl" not in calls, calls
    assert "after 3 kill rounds" in console.read_text()
    # Found never: one round still runs, for what pgrep -u cannot see.
    done, calls, console = kill_loop(tmp_path / "never", found=0)
    assert done.returncode == 0, done.stderr
    assert calls["pgrep"] == [["-u", "conformance"]], calls
    assert calls["runuser"] == [KILL], calls
    assert "after 1 kill rounds" in console.read_text()


def test_ben_005_env_the_kill_loops_kill_is_a_form_the_real_kill_takes(tmp_path: Path) -> None:
    # procps' `kill` (4.0.4, as in the image) refuses `-s KILL -- -1` with
    # its usage, and kills nothing: the real run at d2000932 showed it. The
    # loop's own command, with signal 0 in place of KILL, run by this host's
    # `kill` as the test's user, must be taken.
    version = subprocess.run(["kill", "--version"], capture_output=True, text=True, timeout=30)
    if "procps" not in version.stdout + version.stderr:
        pytest.skip("this host's `kill` is not procps', the image's: its forms differ")
    _, calls, _ = kill_loop(tmp_path, found=1)
    command = calls["runuser"][0][calls["runuser"][0].index("--") + 1 :]
    assert command[:2] == ["kill", "-KILL"], command
    probe = subprocess.run(["kill", "-0", *command[2:]], capture_output=True, text=True, timeout=30)
    assert probe.returncode == 0 and "Usage" not in probe.stderr, probe.stderr


def test_ben_005_env_a_process_that_outlives_20_kills_powers_the_vm_off_with_no_result(
    tmp_path: Path,
) -> None:
    done, calls, console = kill_loop(tmp_path, found=10**6)
    assert done.returncode != 0, done.stderr
    assert calls["runuser"] == [KILL] * 20, len(calls["runuser"])
    assert calls["systemctl"] == [["poweroff"]], calls
    assert "outlived 20 kills" in console.read_text()


def test_ben_005_env_the_build_boot_masks_cron() -> None:
    # A cron job of `conformance` could start after the kill loop (C1 of
    # tester 2's delta read): cron is masked in the image.
    text = vm().user_data(vm().pins())
    boot = text.split("bootcmd:", 1)[1].split("\n" + "runcmd:", 1)[0]
    assert re.search(r"systemctl.*mask.*--now.*cron\.service", boot), boot


@LINUX_ONLY
def test_ben_005_env_a_console_that_cannot_be_kept_is_said(tmp_path: Path) -> None:
    # The VM's console goes to `vm-serial.log` exactly: a directory there
    # is an error, said, and the run still gives its own code (T4).
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        RESULTS_OF
        + "serial = next(a[5:] for a in sys.argv if a.startswith('file:'))\n"
        + "open(serial, 'w').write('the console\\n')\n"
        + "os.mkdir(os.path.join(results, 'vm-serial.log'))\n"
        + "open(os.path.join(results, 'exit-code'), 'w').write('0\\n')\n"
        + "sys.exit(0)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert "the VM's console was not kept (EISDIR)" in done.stderr, done.stderr
    assert "Traceback" not in done.stderr, done.stderr


def test_ben_005_env_a_host_input_that_cannot_be_measured_is_refused(tmp_path: Path) -> None:
    fd = os.open(tmp_path, os.O_RDONLY)
    for level in range(20):
        name = f"{level:02d}" + "d" * 248
        os.mkdir(name, dir_fd=fd)
        below = os.open(name, os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = below
    os.close(fd)
    with pytest.raises(vm().Refused, match="ENAMETOOLONG"):
        vm().size_of([tmp_path])


@LINUX_ONLY
def test_ben_005_env_a_build_whose_cache_has_a_comma_fetches_nothing(tmp_path: Path) -> None:
    cache = tmp_path / "ca,che"
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path / "home"),
        "XDG_CACHE_HOME": str(cache),
        "CONFORMANCE_QEMU_IMG": str(qemu_img),
        "QEMU_IMG_LOG": str(tmp_path / "qemu-img.log"),
        "CONFORMANCE_VM_FREE_BYTES": str(100 * GIB),
        # Were the check made after the fetch, the fetch fails here at once.
        "HTTPS_PROXY": "http://127.0.0.1:9",
        "https_proxy": "http://127.0.0.1:9",
    }
    done = subprocess.run(
        [sys.executable, "-m", "callgate_conformance.vm", "build"],
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 2, done.stderr
    assert "comma" in done.stderr and str(cache) in done.stderr, done.stderr
    assert not (cache / "callgate-conformance" / "base").exists(), "the build fetched"
    assert not (tmp_path / "qemu-img.log").exists()


@LINUX_ONLY
def test_ben_005_env_an_exit_code_of_255_is_the_runs_own(tmp_path: Path) -> None:
    qemu = stand_in(
        tmp_path / "bin",
        "qemu",
        RESULTS_OF + "open(os.path.join(results, 'exit-code'), 'w').write('255\\n')\nsys.exit(0)",
    )
    qemu_img = stand_in(tmp_path / "bin", "qemu-img", QEMU_IMG)
    done = subprocess.run(
        run_command(tmp_path),
        capture_output=True,
        text=True,
        env=environment(tmp_path, qemu, qemu_img),
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 255, done.stderr


def test_ben_005_env_a_host_that_is_not_linux_is_refused_in_one_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(vm().sys, "platform", "darwin")
    for argv in (
        ["build", "--out", str(tmp_path / "image.qcow2")],
        ["run", "--binaries", str(tmp_path), "--results", str(tmp_path), "--dry-run"],
    ):
        assert vm().main(argv) == 2, argv
        said = capsys.readouterr().err
        assert said.count("\n") == 1, said
        assert "Linux" in said and "darwin" in said, said
        assert "Traceback" not in said, said
    assert not list(tmp_path.iterdir()), "a refused command made something"
