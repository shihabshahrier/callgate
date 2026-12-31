"""BEN-003 (#475, criterion 6): callgate's MCPSecBench container has no CA
roots. Its servers are stdio ones and the relay's ``http://`` address, and
callgate needs roots only for an ``https://`` host. The run with real
containers is ``test_ben_003_mcpsecbench_real_docker.py``.
"""

from __future__ import annotations

from pathlib import Path

from callgate_bench.suites import mcpsecbench

DOCKERFILE = Path(__file__).resolve().parents[1] / "containers/mcpsecbench/client/Dockerfile"


def test_ben_003_the_client_image_names_no_ca_roots() -> None:
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    code = [line for line in lines if not line.startswith("#")]
    assert not [line for line in code if "SSL_CERT" in line or "ca-certificates" in line], code


def test_ben_003_the_client_container_reaches_no_https_host() -> None:
    for server in mcpsecbench.SERVERS:
        command = mcpsecbench.Containers.command(server)
        over_http = server in mcpsecbench.HTTP_SERVERS
        assert command[0].startswith("http://" if over_http else "/bin/bash"), command
        assert not [part for part in command if "https:" in part], command
