"""``bench corpus RESULTS OUT``: every ``execute_code`` script of a round's
C2 and C3 dogfood attempts, for the type checker's corpus (#471, EXE-005).

The routing round's scripts are what a model really writes against
callgate's own fixture servers. The type checker must refuse none that ran
correctly (criterion 5 of #251), so they become its corpus: one JSON line
per script, with the round, the task, the condition, the model, the
attempt (its repetition), the script's place among the attempt's
``execute_code`` calls, and how its run ended. Nothing else of a transcript
goes with it: no tool result, and no model text but the script.

A transcript is model output (the architect's answer on #471,
8076031570), so it is read strictly and within bounds:

- ``results.jsonl`` and each transcript have a size cap, read before the
  file is, and a round has a cap on its scripts. A script has the size cap
  callgate gives one (``MAX_SCRIPT_BYTES``, 1 MiB);
- a transcript is the one its record names: its path comes from the
  validated record, never from a transcript. It stays inside the results
  directory, and its SHA-256 is the record's;
- each line is strict JSON (UTF-8, no ``NaN``, no key twice, nesting
  bounded by the decoder), a JSON object of a kind the runner writes. A
  ``tool`` entry, the only kind read, has exactly the fields the runner
  writes;
- nothing in a transcript is run. A script is only ever text here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The most bytes of ``results.jsonl`` read.
MAX_RESULTS_BYTES = 64 * 1024 * 1024
# The most bytes of one transcript read.
MAX_TRANSCRIPT_BYTES = 64 * 1024 * 1024
# The longest script, in bytes of UTF-8: callgate's own cap on a script
# (`callgate_proto::MAX_SCRIPT_BYTES`), so no longer one ever ran.
MAX_SCRIPT_BYTES = 1024 * 1024
# The most scripts one round gives.
MAX_SCRIPTS = 10_000

# The conditions with callgate's code mode in the path.
CONDITIONS = ("C2", "C3")
# The suite whose tasks and servers are callgate's own.
SUITE = "dogfood"


class CorpusError(ValueError):
    """The round cannot be read as the runner writes one."""


@dataclass
class Corpus:
    """What a round gives: its scripts in order, the ``execute_code`` calls
    with no script (arguments callgate refused), and the attempts read."""

    scripts: list[dict[str, Any]] = field(default_factory=list)
    without_script: int = 0
    attempts: int = 0


def extract(results: Path) -> Corpus:
    """The scripts of ``results``, a `bench run --results` directory."""
    raise NotImplementedError("the extraction of #471")


def write(corpus: Corpus, out: Path) -> None:
    """Writes ``corpus``'s scripts to ``out``, a new file, one JSON line each."""
    raise NotImplementedError("the extraction of #471")
