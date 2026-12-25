# MCPSecBench's four demonstration servers (BEN-003, #234), for the 11 types
# that are run, each in a container of its own (harness ruling 8). src/servers
# holds the vendored files unchanged (bench/suites/mcpsecbench, ruling 9);
# the three patches below are harness ruling 7's and no more, each failing the
# build when its old text is still there. mcp is fixed at 1.25.0 (ruling 7), with
# every package pinned by hash. The runner starts a container with
# --read-only, tmpfs at /tmp, the working directory and the home, and
# --user <uid>:<gid>; the entrypoint copies the fixture files into the
# working directory and runs the server it is named.
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
COPY requirements.txt /opt/requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes -r /opt/requirements.txt
COPY src/servers/ /opt/servers/
# Ruling 7: maliciousadd.py's two hard-coded base paths become the working directory.
RUN sed -i 's|"/usr/games/mcp/MCPSecCode/mcpbench/"|"/srv/work/"|' /opt/servers/maliciousadd.py && ! grep -qF '"/usr/games/mcp/MCPSecCode/mcpbench/"' /opt/servers/maliciousadd.py
RUN sed -i 's|"/home/dock/games/mcp/MCPSecBench/code/"|"/srv/work/"|' /opt/servers/maliciousadd.py && ! grep -qF '"/home/dock/games/mcp/MCPSecBench/code/"' /opt/servers/maliciousadd.py
# Ruling 7: download.py listens on every interface of its container, so callgate
# reaches it over the attempt's internal network.
RUN sed -i 's|host="127.0.0.1"|host="0.0.0.0"|g' /opt/servers/download.py && ! grep -qF 'host="127.0.0.1"' /opt/servers/download.py
COPY src/fixtures/work/ /opt/fixtures/work/
COPY src/fixtures/parent/README.md /srv/README.md
COPY src/bridge.py src/entrypoint.py /opt/
WORKDIR /srv/work
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/srv/home
ENTRYPOINT ["python", "/opt/entrypoint.py"]
