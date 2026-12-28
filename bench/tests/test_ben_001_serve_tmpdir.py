"""EXE-003 (#422), criterion 5, item 1 of the tester's review of #426: every
``callgate`` a round starts, ``serve`` and the commands around it, gets the
bench's own ``TMPDIR``, so that under ``cargo xtask ci``, which gives its
bench step a ``TMPDIR`` of the run's own, the workers' scratch homes are made
there and counted, never in ``/tmp``.
"""

from __future__ import annotations

from pathlib import Path

from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
    reference_model,
    run_bench,
    serves,
    starts,
)
from test_ben_001_run_callgate import some_tasks


def test_exe_003_every_callgate_a_round_starts_gets_the_benchs_tmpdir(tmp_path: Path) -> None:
    first, _, _ = some_tasks()
    wrapper, log = callgate_wrapper(tmp_path / "bin", real_callgate())
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    with FakeProvider(reference_model([first])) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[first.id])
        done = run_bench(
            "run",
            "--results",
            tmp_path / "results",
            round_path,
            env={
                "CALLGATE_BIN": str(wrapper),
                KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
                "TMPDIR": str(tmpdir),
            },
        )
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    assert serves(log), "callgate serve was not started"
    without = [
        (start["argv"], start["env"].get("TMPDIR"))
        for start in starts(log)
        if start["env"].get("TMPDIR") != str(tmpdir)
    ]
    assert without == [], f"callgate started without the bench's TMPDIR: {without}"
    left = sorted(
        p.name
        for p in tmpdir.iterdir()
        if p.name.startswith(("callgate-serve-", "callgate-worker-"))
    )
    assert left == [], f"the round's serves left these in its TMPDIR: {left}"
