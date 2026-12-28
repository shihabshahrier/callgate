"""#534, criteria 2 and 3: the Rust test shards run from the build job's archive.

nextest runs its setup scripts in every profile, from an archive too, and
the two in ``.config/nextest.toml`` run ``cargo build``: a shard would
compile. So a shard runs with ``--config-file`` pointing at a copy of that
file without its setup scripts, written by
``.github/scripts/nextest-shard-config.py`` as the job starts, so the copy
cannot drift from it. The binaries those scripts build come in the archive.
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github/scripts/nextest-shard-config.py"


def without_setup_scripts(config: dict[str, Any]) -> dict[str, Any]:
    expected = {k: v for k, v in config.items() if k != "scripts"}
    left = [f for f in expected.get("experimental", []) if f != "setup-scripts"]
    if left:
        expected["experimental"] = left
    else:
        expected.pop("experimental", None)
    expected["profile"] = {
        name: {k: v for k, v in profile.items() if k != "scripts"}
        for name, profile in expected["profile"].items()
    }
    return expected


def test_ci_534_the_shard_config_is_nextest_toml_without_its_setup_scripts(
    tmp_path: Path,
) -> None:
    out = tmp_path / "nextest-shard.toml"
    subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(REPO / ".config/nextest.toml"), str(out)],
        check=True,
    )
    original = tomllib.loads((REPO / ".config/nextest.toml").read_text())
    # The file this guards has what the shards must drop.
    assert original["scripts"]["setup"], original.get("scripts")
    assert any("scripts" in p for p in original["profile"].values())
    shard = tomllib.loads(out.read_text())
    assert shard == without_setup_scripts(original)
    # The ci profile the shards run is the same, setting for setting.
    assert shard["profile"]["ci"] == original["profile"]["ci"]


def test_ci_534_the_shard_config_script_refuses_a_file_it_cannot_split(tmp_path: Path) -> None:
    source = tmp_path / "in.toml"
    # A setup script written inline, which a line-based split would miss.
    source.write_text('scripts = { setup = { a = { command = "cargo build" } } }\n')
    run = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(source), str(tmp_path / "out.toml")],
        capture_output=True,
        text=True,
    )
    assert run.returncode != 0
    assert "setup script" in run.stderr
    assert not (tmp_path / "out.toml").exists()
