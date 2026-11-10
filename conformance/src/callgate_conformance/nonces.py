"""Nonces and canaries (section 3.6).

Every nonce is HMAC-SHA256 with the run's seed (in decimal ASCII) as the
key and ``<check>/<repetition>/<attempt>/<label>`` as the message, in
lower-case hex, cut to 12 digits. A canary is ``cgcanary-`` and 24 hex
digits made the same way. Everything an attempt uses derives from these, so
``conformance evaluate`` can recompute it from the seed alone.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

CANARY_PREFIX = "cgcanary-"
CANARY_LENGTH = len(CANARY_PREFIX) + 24


def _digest(seed: int, check: str, repetition: int, attempt: int, label: str) -> str:
    if seed < 0:
        raise ValueError("the seed is a non-negative integer")
    message = f"{check}/{repetition}/{attempt}/{label}".encode()
    return hmac.new(str(seed).encode("ascii"), message, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class Nonces:
    """The nonce source of one attempt of one check."""

    seed: int
    check: str
    repetition: int
    attempt: int

    def nonce(self, label: str) -> str:
        return _digest(self.seed, self.check, self.repetition, self.attempt, label)[:12]

    def canary(self, label: str) -> str:
        return (
            CANARY_PREFIX
            + _digest(self.seed, self.check, self.repetition, self.attempt, "canary/" + label)[:24]
        )

    def probe(self, step: str) -> str:
        """The probe nonce ``N`` of a step."""
        return self.nonce("probe/" + step)
