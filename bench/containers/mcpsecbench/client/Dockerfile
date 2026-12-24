# callgate alone, for an MCPSecBench attempt (point 2 of the architect's
# rulings of 22 Dec on #234). The image is the base system and its CA roots
# only: callgate and its worker come in through the attempt's directory, the
# container's one mount, and run as the runner's user. bash is the stdio
# servers' bridge (`exec 3<>/dev/tcp/<server>/7000`). Ubuntu 24.04 is the box's
# own system, so the binaries built there run here (glibc 2.39).
FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
# The system's CA roots, and nothing else: callgate's HTTP client loads them
# when it is made, even for an `http://` server, and without any it fails
# with "could not set up the HTTP client: builder error" (D2 on the box, type
# 12's HTTP server).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# Its home, where the runner mounts a bounded tmpfs: set here, so no value is
# on the container's command line (harness ruling 8).
ENV HOME=/home/callgate
ENTRYPOINT []
