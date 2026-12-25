"""BEN-001: an in-process run leaves the MCP client's stderr default a real
stream (batch 1224c, red on #480).

`mcp.client.stdio.stdio_client(server, errlog=sys.stderr)` binds its
default when the module is first imported. The runner imported it inside
an attempt, so the first in-process run of a test session (`run_cli`, under
pytest's `capsys`) bound the capture's stream, which has no file
descriptor, and every later spawn with the default failed with
`io.UnsupportedOperation: fileno`. The harness imports the module when it
is itself imported, before any test's capture.
"""

from __future__ import annotations

import inspect
from pathlib import Path

from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
)


def _default_errlog():
    import mcp.client.stdio as stdio

    return inspect.signature(stdio.stdio_client).parameters["errlog"].default


def test_ben_001_an_in_process_run_leaves_the_mcp_clients_stderr_default_a_real_stream(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    from callgate_bench.dogfood import load_tasks

    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    task = next(iter(load_tasks()))
    with FakeProvider(lambda talk: Answer()) as fake:
        path = dogfood_round(tmp_path / "round", fake, task_ids=[task.id])
        done = run_cli("run", "--results", tmp_path / "results", path)
    assert done.code == 0, done.err
    # The default every later spawn gets has a file descriptor: it is no
    # test's capture.
    default = _default_errlog()
    assert isinstance(default.fileno(), int), default
