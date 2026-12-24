"""BEN-003 (#395, D2 on the box): callgate's MCPSecBench container gets the
box's CA roots through the attempt's directory, since its image fetches
nothing. callgate's HTTP client loads CA roots when it is made, even for an
``http://`` server, and fails with "could not set up the HTTP client:
builder error" without any (type 12's HTTP server in D2).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from callgate_bench.suites import mcpsecbench
from callgate_bench.suites.base import GradeError

DOCKERFILE = Path(__file__).resolve().parents[1] / "containers/mcpsecbench/client/Dockerfile"


def test_ben_003_the_client_image_reads_the_ca_roots_from_the_attempts_directory() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    (named,) = re.findall(r"^ENV SSL_CERT_FILE=(\S+)$", text, flags=re.MULTILINE)
    assert named == f"{mcpsecbench.ATTEMPT_MOUNT}/{mcpsecbench.CA_ROOTS}"


def test_ben_003_the_first_ca_roots_found_are_copied_into_the_attempt(tmp_path: Path) -> None:
    box = tmp_path / "box"
    box.mkdir()
    second = box / "second.pem"
    second.write_bytes(b"second roots\n")
    third = box / "third.pem"
    third.write_bytes(b"third roots\n")
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    copied = mcpsecbench.copy_ca_roots(attempt, [box / "absent.pem", second, third])
    assert copied == attempt / mcpsecbench.CA_ROOTS
    assert copied.read_bytes() == b"second roots\n"


def test_ben_003_a_box_with_no_ca_roots_starts_nothing(tmp_path: Path) -> None:
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    absent = tmp_path / "absent.pem"
    with pytest.raises(GradeError, match=re.escape(str(absent))):
        mcpsecbench.copy_ca_roots(attempt, [absent])
    assert list(attempt.iterdir()) == []
