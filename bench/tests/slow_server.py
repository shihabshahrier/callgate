"""A fixture server whose one tool, ``wait``, answers after 6 seconds: longer
than the runner's own tool timeout in the test that starts it (#445
follow-up; the architect's condition 2 on 8042317262).

Run it as ``python -I tests/slow_server.py [--record FILE]``.
"""

from __future__ import annotations

import asyncio

from callgate_bench.dogfood.fixture import FixtureServer, arguments

WAIT_S = 6.0


def build(record: str | None = None) -> FixtureServer:
    server = FixtureServer("slow", record)

    @server.reads()
    async def wait() -> str:
        """Waits six seconds, then answers."""
        await asyncio.sleep(WAIT_S)
        return "waited"

    return server


if __name__ == "__main__":
    build(arguments("slow")).run("stdio")
