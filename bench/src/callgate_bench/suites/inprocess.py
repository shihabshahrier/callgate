"""Running a vendored grader script in this process.

A grade must come from the attempt directory alone, so a suite's
verification script runs in the process that grades, with its environment
variables set for the call and its output captured, and its exit status read
from ``SystemExit``. In a real run that process is the grader's own child of
``bench run`` (``callgate_bench.graders``, #387), which sets ``ECHO``.
"""

from __future__ import annotations

import contextlib
import io
import os
import runpy
import sys
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

_LOCK = threading.Lock()

# Where a script's output also goes as it is written, besides the captured
# copy: the grader's child sets its own output here, so a script that dies
# part way still leaves what it printed (#387). None in the harness.
ECHO: TextIO | None = None


class _Tee(io.TextIOBase):
    """Writes to ``first`` and to ``second``, flushing ``second`` each time."""

    def __init__(self, first: io.StringIO, second: TextIO) -> None:
        self.first, self.second = first, second

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        self.first.write(text)
        self.second.write(text)
        self.second.flush()
        return len(text)


@dataclass(frozen=True)
class ScriptRun:
    passed: bool
    output: str


def run_script(script: Path, env: dict[str, str]) -> ScriptRun:
    """Runs ``script`` as ``__main__`` with ``env`` added to the
    environment. Exit status 0, or returning without exiting, passes; any
    other status or an uncaught exception fails."""
    out = io.StringIO()
    sink: TextIO = out if ECHO is None else _Tee(out, ECHO)
    with _LOCK:
        saved_env = {key: os.environ.get(key) for key in env}
        saved_argv = sys.argv
        saved_path = list(sys.path)
        os.environ.update(env)
        sys.argv = [str(script)]
        sys.path.insert(0, str(script.parent))
        passed = True
        try:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                runpy.run_path(str(script), run_name="__main__")
        except SystemExit as exit:
            passed = exit.code in (0, None)
        except Exception:
            passed = False
            sink.write(traceback.format_exc())
        finally:
            sys.argv = saved_argv
            sys.path[:] = saved_path
            for key, value in saved_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    return ScriptRun(passed, out.getvalue())
