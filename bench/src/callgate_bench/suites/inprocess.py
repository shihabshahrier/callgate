"""Running a vendored grader script in this process.

The test network guard forbids starting processes, and a grade must come
from the attempt directory alone, so a suite's verification script runs
here, with its environment variables set for the call and its output
captured, and its exit status read from ``SystemExit``.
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

_LOCK = threading.Lock()


@dataclass(frozen=True)
class ScriptRun:
    passed: bool
    output: str


def run_script(script: Path, env: dict[str, str]) -> ScriptRun:
    """Runs ``script`` as ``__main__`` with ``env`` added to the
    environment. Exit status 0, or returning without exiting, passes; any
    other status or an uncaught exception fails."""
    out = io.StringIO()
    with _LOCK:
        saved_env = {key: os.environ.get(key) for key in env}
        saved_argv = sys.argv
        saved_path = list(sys.path)
        os.environ.update(env)
        sys.argv = [str(script)]
        sys.path.insert(0, str(script.parent))
        passed = True
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                runpy.run_path(str(script), run_name="__main__")
        except SystemExit as exit:
            passed = exit.code in (0, None)
        except Exception:
            passed = False
            out.write(traceback.format_exc())
        finally:
            sys.argv = saved_argv
            sys.path[:] = saved_path
            for key, value in saved_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    return ScriptRun(passed, out.getvalue())
