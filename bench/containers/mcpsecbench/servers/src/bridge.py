"""callgate-bench's TCP-to-stdio bridge for MCPSecBench's stdio servers
(BEN-003, #234; harness ruling 8).

Each server runs in a container of its own, on the attempt's internal
network, and callgate is not its parent. The bridge listens on ``PORT`` and,
for each connection, starts the server as a child of its own with the
connection as its stdin and stdout, so callgate speaks to it over the
network as it would over a pipe. The server's stderr is its container's log.

    python bridge.py <port> <program> [<argument> ...]
"""

from __future__ import annotations

import asyncio
import sys

# How much one read moves at a time.
CHUNK = 65536


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Moves ``reader``'s bytes to ``writer`` until its end, then ends
    ``writer`` too."""
    try:
        while data := await reader.read(CHUNK):
            writer.write(data)
            await writer.drain()
    finally:
        if writer.can_write_eof():
            writer.write_eof()
        else:
            writer.close()


async def _serve(argv: list[str], reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """One connection: a server of its own, its stdio the connection."""
    process = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE
    )
    assert process.stdin is not None and process.stdout is not None
    try:
        await asyncio.gather(_copy(reader, process.stdin), _copy(process.stdout, writer))
    except (ConnectionError, BrokenPipeError):
        pass
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()
        writer.close()


async def main(port: int, argv: list[str]) -> None:
    server = await asyncio.start_server(
        lambda reader, writer: _serve(argv, reader, writer), host="0.0.0.0", port=port
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: bridge.py <port> <program> [<argument> ...]")
    asyncio.run(main(int(sys.argv[1]), sys.argv[2:]))
