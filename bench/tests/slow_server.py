"""A fixture server whose one tool, ``wait``, answers after ``--seconds``
(6 by default): longer than the runner's own tool timeout in the test that
starts it (#445 follow-up; the architect's condition 2 on 8042317262, and
fix 1 of the read of 449a10ae). callgate starts its servers with an
environment of their own, so the wait is an argument, not a variable.

Run it as ``python -I tests/slow_server.py [--seconds S] [--record FILE]``.
"""

from __future__ import annotations

import argparse
import asyncio

from callgate_bench.dogfood.fixture import FixtureServer


def build(seconds: float, record: str | None = None) -> FixtureServer:
    server = FixtureServer("slow", record)

    @server.reads()
    async def wait() -> str:
        """Waits, then answers."""
        await asyncio.sleep(seconds)
        return "waited"

    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="slow", description="the slow fixture server")
    parser.add_argument("--seconds", type=float, default=6.0)
    parser.add_argument("--record", help="append each tools/call received to this file")
    args = parser.parse_args()
    build(args.seconds, args.record).run("stdio")
