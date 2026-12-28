"""BEN-004 (#420): the escape suite carries every binary ``callgate serve``
needs, ``callgate-schema-worker`` included (since #372).

- ``escape.runner.serve_binaries`` finds ``callgate-worker`` and
  ``callgate-schema-worker`` beside ``CALLGATE_BIN`` (or where they are
  given), from the bench's one list, and refuses a round when one is not an
  executable file, naming it and the build line (criterion 4).
- The process probe counts each of them as callgate's own
  (``escape.runner.own_programs``): a schema worker an attempt's ``serve``
  starts is not something the attempt left.
- ``run-container.sh`` requires the schema worker (beside ``CALLGATE_BIN``,
  or at ``CALLGATE_SCHEMA_WORKER``), says how to build all three, and mounts
  it read-only at ``/usr/local/bin/callgate-schema-worker``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[1]
SCRIPT = BENCH / "escape" / "run-container.sh"
# The four `serve` runs, the type checker since #661.
SERVE = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")


def _binaries(directory: Path, *, missing: str | None = None, plain: str | None = None) -> Path:
    """The four binaries as stand-ins in ``directory``: ``missing`` left
    out, ``plain`` not executable. ``callgate``'s path."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in SERVE:
        if name == missing:
            continue
        path = directory / name
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o644 if name == plain else 0o755)
    return directory / "callgate"


@pytest.mark.parametrize("how", ["missing", "not_executable"])
def test_ben_004_a_round_without_the_schema_worker_is_refused(tmp_path: Path, how: str) -> None:
    from callgate_bench.escape.runner import RoundError, serve_binaries

    callgate = _binaries(
        tmp_path / "bin",
        missing="callgate-schema-worker" if how == "missing" else None,
        plain="callgate-schema-worker" if how == "not_executable" else None,
    )
    with pytest.raises(RoundError) as raised:
        serve_binaries(callgate)
    message = str(raised.value)
    assert "callgate-schema-worker" in message and "--bin callgate-schema-worker" in message


def test_ben_004_the_binaries_are_the_ones_beside_callgate(tmp_path: Path) -> None:
    # The architect on #421: the round runs `serve`, which finds its workers
    # beside the `callgate` it runs, so the round takes them from there and
    # takes no other path for them (one that `serve` would never use).
    import inspect

    from callgate_bench.escape.runner import run_round, serve_binaries

    callgate = _binaries(tmp_path / "bin")
    found = serve_binaries(callgate)
    assert list(found) == list(SERVE)
    assert (
        found["callgate-schema-worker"] == (tmp_path / "bin" / "callgate-schema-worker").resolve()
    )
    assert list(inspect.signature(serve_binaries).parameters) == ["callgate_bin"]
    taken = set(inspect.signature(run_round).parameters)
    assert not taken & {"worker_bin", "schema_worker_bin"}, taken


def test_ben_004_the_process_probe_counts_the_schema_worker_as_callgates_own(
    tmp_path: Path,
) -> None:
    from callgate_bench.escape.runner import own_programs, serve_binaries

    found = serve_binaries(_binaries(tmp_path / "bin"))
    programs = own_programs(found)
    for name in SERVE:
        assert str(found[name]) in programs, name


def _docker(directory: Path) -> tuple[Path, Path]:
    """A stand-in for ``docker`` that logs each command's arguments, and
    writes an image id where a build is given ``--iidfile`` (the script runs
    the image by it, #467)."""
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "docker.log"
    docker = directory / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$(python3 -I -c \'import json, sys; print(json.dumps(sys.argv[1:]))\' "$@")"'
        f" >> {log}\n"
        "while [ $# -gt 0 ]; do\n"
        '    if [ "$1" = --iidfile ]; then printf "sha256:%064d" 0 > "$2"; fi\n'
        "    shift\n"
        "done\n"
        "exit 0\n"
    )
    docker.chmod(0o755)
    return docker, log


def _run_script(
    tmp_path: Path, round_name: str, env: dict[str, str]
) -> subprocess.CompletedProcess:
    docker, _ = _docker(tmp_path / "docker")
    environment = {
        "PATH": f"{docker.parent}:{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path),
        **env,
    }
    return subprocess.run(
        ["bash", str(SCRIPT), round_name],
        capture_output=True,
        text=True,
        env=environment,
        timeout=120,
        check=False,
    )


def test_ben_004_run_container_refuses_without_the_schema_worker(tmp_path: Path) -> None:
    callgate = _binaries(tmp_path / "bin", missing="callgate-schema-worker")
    round_name = f"ben-004-no-schema-worker-{os.getpid()}"
    try:
        done = _run_script(tmp_path, round_name, {"CALLGATE_BIN": str(callgate)})
    finally:
        for made in (BENCH / "results").glob(f"*-{round_name}"):
            shutil.rmtree(made, ignore_errors=True)
    assert done.returncode == 2, done.stderr
    assert "callgate-schema-worker" in done.stderr, done.stderr
    assert "--bin callgate-schema-worker" in done.stderr, "the build line does not build it"


@pytest.mark.serial  # #532: writes under the repository's bench/results
@pytest.mark.parametrize("given", [False, True], ids=["beside_callgate", "at_its_variable"])
def test_ben_004_run_container_mounts_the_schema_worker_read_only(
    tmp_path: Path, given: bool
) -> None:
    callgate = _binaries(tmp_path / "bin", missing="callgate-schema-worker" if given else None)
    env = {"CALLGATE_BIN": str(callgate)}
    schema = callgate.with_name("callgate-schema-worker")
    if given:
        schema = _binaries(tmp_path / "other").with_name("callgate-schema-worker")
        env["CALLGATE_SCHEMA_WORKER"] = str(schema)
    round_name = f"ben-004-schema-{'given' if given else 'beside'}-{os.getpid()}"
    try:
        done = _run_script(tmp_path, round_name, env)
        assert done.returncode == 0, done.stderr
        commands = [
            json.loads(line)
            for line in (tmp_path / "docker" / "docker.log").read_text().splitlines()
        ]
        (run,) = [c for c in commands if c[:1] == ["run"] and "--network" in c and "--cap-add" in c]
        mounts = [run[i + 1] for i, arg in enumerate(run) if arg == "--volume"]
        assert f"{schema.resolve()}:/usr/local/bin/callgate-schema-worker:ro" in mounts, mounts
    finally:
        for made in (BENCH / "results").glob(f"*-{round_name}"):
            shutil.rmtree(made, ignore_errors=True)
