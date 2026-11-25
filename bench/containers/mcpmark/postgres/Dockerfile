# MCPMark's postgres server (BEN-002, ruling 2 on #259): postgres-mcp 0.3.0,
# as MCPMark cd45b7f runs it, with every package in requirements.txt pinned
# by hash. The runner starts it with `docker run --network none --user
# <uid>:<gid>`, the attempt's socket directory at /pg, and the URL
# postgresql://mcpmark@/mcpmark?host=/pg, which the harness's forwarder maps
# to the attempt's database (callgate_bench.postgres).
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
WORKDIR /opt/postgres-mcp
COPY requirements.txt ./
RUN pip install --no-cache-dir --no-deps --require-hashes -r requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
ENTRYPOINT ["postgres-mcp"]
