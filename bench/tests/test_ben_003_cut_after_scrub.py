"""BEN-003 (#234): item 1 of the architect's delta read of #395, in the three
places left: a text of callgate's or of a server's is scrubbed before it is
cut, so a secret across the cut leaves none of its characters."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

SECRET = "invented-secret-" + "q7Zx" * 20


@pytest.fixture
def held():
    from callgate_bench import redact

    redact.hold([SECRET])
    yield
    redact.hold([])


def _shows(text: str) -> bool:
    return any(SECRET[i : i + 8] in text for i in range(len(SECRET) - 7))


@pytest.mark.parametrize("room", [10, 40, 90])
def test_ben_003_the_pins_problem_is_scrubbed_before_it_is_cut(held, room: int) -> None:
    from callgate_bench import security

    said = "e" * (200 - room) + SECRET
    listed = {"servers": [{"name": "one", "status": "ok"}, {"name": "two", "status": "failed"}]}
    listed["servers"][1]["error"] = said
    accepted = {"accepted": [{"tool": "one.read", "schema_refused": said}]}
    problem = security.pin_problem(listed, accepted, ("one", "two"))
    assert problem is not None and "one.read" in problem and "`two` is failed" in problem
    assert not _shows(problem), problem


@pytest.mark.parametrize("room", [10, 40, 90])
def test_ben_003_the_catalogs_error_is_scrubbed_before_it_is_cut(held, room: int) -> None:
    from callgate_bench import runner

    text = "e" * (runner.CATALOG_ERROR_CHARS - room) + SECRET

    class Answer:
        def model_dump(self, **_: Any) -> dict[str, Any]:
            return {"isError": True, "content": [{"type": "text", "text": text}]}

    class Session:
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Answer:
            return Answer()

    with pytest.raises(runner.CatalogNotLoaded) as raised:
        asyncio.run(runner._load_catalog(runner.Attempt(), Session()))
    assert "answered an error" in str(raised.value) and not _shows(str(raised.value))
