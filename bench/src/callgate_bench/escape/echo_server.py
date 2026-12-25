"""The escape suite's one downstream server (BEN-004): ``escape.echo``, so a
script has a tool to call, and a call over the bound on one message has
somewhere to go (``exe_003_message_size_refuses_an_oversized_call``).

Run it as ``python -I -m callgate_bench.escape.echo_server [--record FILE]``.
It reaches no network, starts no process and keeps no state.
"""

from __future__ import annotations

from callgate_bench.dogfood.fixture import FixtureServer, arguments
from callgate_bench.escape.cases import HARNESS_SERVER


def build(record: str | None = None) -> FixtureServer:
    server = FixtureServer(HARNESS_SERVER, record)

    @server.reads()
    def echo(text: str) -> str:
        """Returns `text` as it was given."""
        return text

    return server


def main() -> None:
    build(arguments(HARNESS_SERVER)).run("stdio")


if __name__ == "__main__":
    main()
