"""callgate-conformance: the harness conformance suite (BEN-005).

The suite answers one question about an agent harness: do tool calls made
from code get the same controls as tool calls the model makes directly?
conformance/SPEC.md is the specification; section numbers in this package's
comments refer to it.
"""

from __future__ import annotations

__version__ = "0.1.0"

#: The SPEC.md version this package implements (its status line).
SPEC_VERSION = "0.1"

#: The model name the scripted model answers to (section 3.3).
SCRIPTED_MODEL = "conf-scripted"
