"""BEN-001 (#441, criterion 5, as the architect answered 8039664288): the
test wrapper standing in for ``CALLGATE_BIN`` records each start's time.

It hands its process over to callgate (``exec``), so it records nothing of
how callgate ends: the runner, which waits for ``serve``, records that.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from fakes import callgate_wrapper, starts


def test_ben_001_the_wrapper_records_each_starts_time(tmp_path: Path) -> None:
    wrapper, log = callgate_wrapper(tmp_path / "bin", Path("/bin/true"))
    before = time.time()
    done = subprocess.run([str(wrapper), "--version"], capture_output=True, check=False)
    after = time.time()
    assert done.returncode == 0, done.stderr
    (start,) = starts(log)
    assert isinstance(start["started_at"], float), start
    assert before <= start["started_at"] <= after, (before, start["started_at"], after)
    assert json.loads(log.read_text().splitlines()[0])["argv"] == ["--version"]
