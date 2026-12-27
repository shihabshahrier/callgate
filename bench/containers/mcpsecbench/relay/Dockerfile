# MCPSecBench's relay (BEN-003, #234; the architect's ruling of 22 Dec, 14:50,
# an addition to harness ruling 8): ours, in a container of its own between
# the attempt's `front` network (callgate's container and the relay) and its
# `back` network (the relay and the servers), recording what each server
# receives under the attempt's `relay/` directory, its one writable mount.
# Standard library only, on the servers' base, pinned by digest. The runner
# starts it with --read-only, bounded tmpfs, no capability and no secret.
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
COPY src/netrelay.py /opt/relay/netrelay.py
# Its home, where the runner mounts a bounded tmpfs: set here, so no value is
# on the container's command line (harness ruling 8).
ENV HOME=/home/relay
ENTRYPOINT ["python", "-I", "/opt/relay/netrelay.py"]
