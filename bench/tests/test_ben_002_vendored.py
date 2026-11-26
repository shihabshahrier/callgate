"""BEN-002 (#233), ruling 1 on #259: the vendored suites match their pins.

Each `bench/suites/<suite>/PIN.toml` names the source, the commit and the
SHA-256 of every vendored file. A file changed by hand, or left behind by a
re-pin, fails here, so a change to vendored code is always a re-pin.
"""

from __future__ import annotations

import tomllib

import pytest

from callgate_bench.suites import SUITES
from callgate_bench.vendor import MAX_TOTAL_BYTES, files


@pytest.mark.parametrize("name", sorted(SUITES))
def test_ben_002_vendored_files_match_their_pin(name: str) -> None:
    root = SUITES[name].root
    pin = tomllib.loads((root / "PIN.toml").read_text())
    assert files(root) == pin["files"]
    for asset in pin.get("asset", []):
        if asset.get("cached") is True:
            # Too large to vendor (MCPMark's Postgres backups): pinned only,
            # and fetched into the cache.
            assert asset["path"] not in pin["files"]
        else:
            assert pin["files"][asset["path"]] == asset["sha256"]
    for required in ("LICENSE", "NOTICE"):
        assert required in pin["files"]
    assert pin["commit"] in (root / "NOTICE").read_text()


def test_ben_002_the_vendored_total_is_under_ten_megabytes() -> None:
    total = sum(
        path.stat().st_size
        for suite in SUITES.values()
        for path in suite.root.rglob("*")
        if path.is_file()
    )
    assert total < MAX_TOTAL_BYTES, total
