# MCP-Universe's yfinance and calculator servers (BEN-002), as its
# mcp/configs/server_list.json runs them at 0df6c42. Only what they import is
# installed: the packages in requirements.txt, each pinned by hash, and the
# upstream files under src/ (see PIN.toml and NOTICE). The runner starts them
# with --user <uid>:<gid>; yfinance, behind the egress proxy, writes its
# caches under HOME.
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
WORKDIR /opt/mcp-universe
COPY requirements.txt ./
RUN pip install --no-cache-dir --no-deps --require-hashes -r requirements.txt
COPY src/ ./
ENV PYTHONPATH=/opt/mcp-universe PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
