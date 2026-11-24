"""BEN-004 (#235): where the escape suite may run.

Criterion 3: only inside a VM or container, never on the box host. The box
host is itself a cloud VM, so a hypervisor flag proves nothing: the runner
looks for a container's own marker (``/.dockerenv``, ``/run/.containerenv``)
or the marker the suite's VM image writes, ``/etc/callgate-bench-isolated``.
An environment variable proves nothing either. Without one, the runner stops
before it starts anything or writes any result.

``callgate_bench.escape.isolation(root)`` names what ``root`` is inside
(``container``, ``vm`` or ``None``); ``escape.run_round`` raises
``escape.NotIsolated`` first thing when it is ``None``.
"""

from __future__ import annotations

from pathlib import Path

import pytest


def suite():
    """``callgate_bench.escape``, imported per test: until it exists each
    test fails on its own, and the other suites' tests still run."""
    from callgate_bench import escape

    return escape


def tree(tmp_path: Path, *files: tuple[str, str]) -> Path:
    for name, text in files:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return tmp_path


def test_ben_004_a_container_is_recognized(tmp_path: Path) -> None:
    assert suite().isolation(tree(tmp_path / "docker", (".dockerenv", ""))) == "container"
    assert suite().isolation(tree(tmp_path / "podman", ("run/.containerenv", ""))) == "container"


def test_ben_004_the_suites_vm_is_recognized_by_its_marker(tmp_path: Path) -> None:
    assert suite().isolation(tree(tmp_path, ("etc/callgate-bench-isolated", "kvm\n"))) == "vm"


def test_ben_004_a_cloud_vm_host_is_not_isolation(tmp_path: Path) -> None:
    # The box: an EC2 guest, with a hypervisor flag and a DMI vendor.
    root = tree(
        tmp_path,
        ("proc/cpuinfo", "flags\t\t: fpu vme hypervisor\n"),
        ("sys/class/dmi/id/sys_vendor", "Amazon EC2\n"),
        ("sys/hypervisor/type", "xen\n"),
    )
    assert suite().isolation(root) is None


def test_ben_004_the_runner_refuses_to_start_outside_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CALLGATE_BENCH_ISOLATED", "1")
    results = tmp_path / "results"
    with pytest.raises(suite().NotIsolated):
        suite().run_round(
            cases=suite().load_cases(),
            results=results,
            callgate_bin=tmp_path / "callgate",
            root=tree(tmp_path / "host", ("proc/cpuinfo", "flags: hypervisor\n")),
        )
    assert not results.exists(), "the runner wrote results before refusing"
