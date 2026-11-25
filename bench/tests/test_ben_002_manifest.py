"""BEN-002 (#233), criterion 6: a round's ``manifest.json``.

``bench run --results DIR`` writes ``DIR/manifest.json`` (plan.md,
"Harness design"): the round's name and seed, the git commit of the
harness, each model with its provider and id, and each suite with its
version (a pinned commit, or ``in-tree`` for the dogfood suite). It is
written for every real run, dogfood included, here through the real
callgate.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from fakes import real_run, reference_model


def tasks() -> list:
    from callgate_bench.dogfood import load_tasks

    return list(load_tasks())


def test_ben_002_a_real_run_writes_its_manifest(tmp_path: Path) -> None:
    single = next(t for t in tasks() if t.kind == "single")
    run = real_run(tmp_path, reference_model([single]), task_ids=[single.id])
    assert run.done.code == 0, run.done.err
    manifest = json.loads((tmp_path / "results" / "manifest.json").read_text())
    assert manifest["round"] and manifest["seed"] is not None, manifest
    assert re.fullmatch(r"[0-9a-f]{40}", manifest["git_commit"]), manifest
    assert manifest["models"] and all(
        {"provider", "id"} <= set(model) for model in manifest["models"]
    ), manifest
    assert {suite["name"]: suite["version"] for suite in manifest["suites"]} == {
        "dogfood": "in-tree"
    }, manifest
