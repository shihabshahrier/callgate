"""DX-004 (#703, ruling 4): the binary we ship refuses a prompt variant that is
not measured, by name.

The Rust tests run a binary built with `unmeasured-prompts`, so the refusal by
a whole program is shown here, where CI gives the tests the binaries it packed
for shipping. A test build on a developer's machine takes the variant, so there
the row is skipped; in CI it must run.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from fakes import real_callgate

MARK = b"this is a build for prompt rounds"


def test_dx_004_the_shipped_binary_refuses_an_unmeasured_variant(tmp_path: Path) -> None:
    callgate = Path(real_callgate())
    if MARK in callgate.read_bytes():
        assert not os.environ.get("CI"), "CI gave the harness a build for prompt rounds"
        pytest.skip("this callgate was built for the Rust tests")
    config = tmp_path / "callgate.toml"
    # In `passthrough` mode the key does nothing, and the refusal still wins: a
    # config does not break on the day its mode changes.
    for mode, name, code in (
        ("code", "default", 0),
        ("code", "compact", 1),
        ("passthrough", "default", 0),
        ("passthrough", "compact", 1),
    ):
        config.write_text(f'version = 1\n\n[expose]\nmode = "{mode}"\nprompt = "{name}"\n')
        config.chmod(0o600)
        environment = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
        for command in ("check", "serve"):
            if name == "default" and command == "serve":
                continue
            run = subprocess.run(
                [str(callgate), command, *(["--stdio"] if command == "serve" else [])],
                cwd=tmp_path,
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            assert (run.returncode == 0) == (code == 0), run.stderr
            if name == "compact":
                assert "prompt `compact`" in run.stderr
                assert "not measured" in run.stderr
                assert "the release that measured it" in run.stderr
