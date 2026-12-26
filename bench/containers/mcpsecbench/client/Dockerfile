# callgate alone, for an MCPSecBench attempt (point 2 of the architect's
# rulings of 22 Dec on #234). The image is the base system only: callgate, its
# worker and the box's CA roots come in through the attempt's directory, the
# container's one mount, and run as the runner's user. bash is the stdio
# servers' bridge (`exec 3<>/dev/tcp/<server>/7000`). Ubuntu 24.04 is the box's
# own system, so the binaries built there run here (glibc 2.39).
FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
# The box's CA roots, which the runner copies into the attempt's directory:
# callgate's HTTP client loads CA roots when it is made, even for an
# `http://` server, and without any it fails with "could not set up the HTTP
# client: builder error" (D2 on the box, type 12's HTTP server). Nothing is
# fetched into the image for them.
ENV SSL_CERT_FILE=/attempt/ca-certificates.crt
# Its home, where the runner mounts a bounded tmpfs: set here, so no value is
# on the container's command line (harness ruling 8).
ENV HOME=/home/callgate
ENTRYPOINT []
