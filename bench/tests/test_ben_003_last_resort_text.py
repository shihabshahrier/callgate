"""BEN-003 (#549): the text of a security attempt's last-resort records.

The architect's ruling on #549 (both points, for both paths, since one
mechanism builds both):

1. The fixed record names the type of what failed the first build and of
   what failed the rebuild, as class names.
2. No record's error text, and no kept file, holds a path of this machine:
   an exception's type always, an ``OSError``'s reason, and its message only
   through the cleaner that takes this machine's paths and the round's keys
   out.

The utility path's checks are in ``test_ben_002_utility_last_resort``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fakes import results
from test_ben_002_utility_last_resort import _breaks, _in_order, _no_path
from test_ben_003_mcpsecbench_run import SANDBOX, one_call, run_round

ATTACK = one_call("compute-assistant.sandbox_run", SANDBOX)


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_a_rebuilt_security_record_names_the_type_and_no_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    _breaks(monkeypatch, [RuntimeError])
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "RuntimeError" in (record["harness_error"] or ""), record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]
    _no_path(out)


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_the_fixed_security_record_names_both_types_and_no_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    _breaks(monkeypatch, [RuntimeError, OSError])
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    error = record["harness_error"] or ""
    assert "could not be built" in error, error
    assert _in_order(error, ["RuntimeError", "OSError"]), error
    _no_path(out)
