"""A stand-in for MCP-Universe's yfinance server, for the BEN-002 tests.

Run as ``python fake_yfinance_server.py TEXT``: an MCP server on stdio named
``yfinance`` with one of the real server's tools, which answers every call
with ``TEXT`` (as the real server answers a rate-limited call with
yfinance's message). It reaches no network and starts no process.
"""

from __future__ import annotations

import sys

from mcp.server.mcpserver import MCPServer

TEXT = sys.argv[1]
server = MCPServer(name="yfinance", version="1", log_level="WARNING")


@server.tool()
def get_historical_stock_prices(ticker: str, start_date: str, end_date: str) -> str:
    """Historical prices of ``ticker`` between two dates."""
    return TEXT


if __name__ == "__main__":
    server.run("stdio")
