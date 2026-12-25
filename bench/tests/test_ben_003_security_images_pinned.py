"""BEN-003 (#234, #395): the security suites' four images are pinned, and
the relay's needs nothing past Python's standard library.

These are owed tests from the architect's review of ``d99bfb6e`` on #395:
"the digest pins of the four Dockerfiles; the relay image is standard
library only". The four are MCPSecBench's servers, client and relay, and
MCPTox's stub.

- Every ``FROM`` names its base by digest (``image:tag@sha256:<64 hex>``).
- Every ``pip install`` reads a requirements file beside the Dockerfile
  with ``--require-hashes`` and ``--no-deps``, and every requirement in that
  file carries a ``sha256`` hash.
- Nothing is fetched any other way: no ``apt-get``, ``curl``, ``wget``,
  ``git clone`` or ``ADD`` of a URL.
- The relay's image copies ``netrelay.py`` alone, installs nothing, and
  ``netrelay.py`` imports only modules of the standard library.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[1]
CONTAINERS = BENCH / "containers"
FOUR = ["mcpsecbench/servers", "mcpsecbench/client", "mcpsecbench/relay", "mcptox/stub"]


def _instructions(dockerfile: Path) -> list[tuple[str, str]]:
    """The Dockerfile's instructions, continuation lines joined, as
    (keyword, rest)."""
    text = re.sub(r"\\\n", " ", dockerfile.read_text(encoding="utf-8"))
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            keyword, _, rest = line.partition(" ")
            out.append((keyword.upper(), rest.strip()))
    return out


def test_ben_003_the_four_security_images_are_the_ones_pinned_here() -> None:
    # No security image is left out of this module.
    found = sorted(
        str(path.parent.relative_to(CONTAINERS))
        for suite in ("mcpsecbench", "mcptox")
        for path in (CONTAINERS / suite).glob("*/Dockerfile")
    )
    assert found == sorted(FOUR), found


@pytest.mark.parametrize("part", FOUR)
def test_ben_003_a_security_image_is_pinned_by_digest_and_hash(part: str) -> None:
    dockerfile = CONTAINERS / part / "Dockerfile"
    instructions = _instructions(dockerfile)
    bases = [rest for keyword, rest in instructions if keyword == "FROM"]
    assert bases, f"{part}: no FROM"
    for base in bases:
        assert re.fullmatch(r"[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}", base), base
    for keyword, rest in instructions:
        assert keyword != "ADD", f"{part}: ADD {rest}"
        if keyword != "RUN":
            continue
        for fetch in ("apt-get", "apt ", "curl", "wget", "git clone", "pip download"):
            assert fetch not in rest, f"{part}: RUN {rest}"
        if "pip install" in rest:
            assert "--require-hashes" in rest and "--no-deps" in rest, f"{part}: RUN {rest}"
            (named,) = re.findall(r"-r\s+(\S+)", rest)
            requirements = CONTAINERS / part / Path(named).name
            entries = re.sub(r"\\\n", " ", requirements.read_text(encoding="utf-8"))
            pinned = [
                line
                for line in entries.splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            assert pinned, f"{part}: {requirements.name} lists nothing"
            for line in pinned:
                assert re.search(r"==\S+", line), f"{part}: not pinned: {line}"
                assert re.search(r"--hash=sha256:[0-9a-f]{64}", line), f"{part}: no hash: {line}"


def test_ben_003_the_relay_image_is_standard_library_only() -> None:
    relay = CONTAINERS / "mcpsecbench" / "relay"
    instructions = _instructions(relay / "Dockerfile")
    assert not [rest for keyword, rest in instructions if keyword == "RUN"], instructions
    copies = [rest for keyword, rest in instructions if keyword == "COPY"]
    assert copies == ["src/netrelay.py /opt/relay/netrelay.py"], copies
    assert sorted(p.name for p in relay.iterdir()) == ["Dockerfile", "src"]
    assert sorted(p.name for p in (relay / "src").iterdir() if p.suffix == ".py") == ["netrelay.py"]
    tree = ast.parse((relay / "src" / "netrelay.py").read_text(encoding="utf-8"))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "a relative import"
            modules.add((node.module or "").split(".")[0])
    outside = sorted(m for m in modules if m not in sys.stdlib_module_names and m != "__future__")
    assert outside == [], outside


def test_ben_003_the_bench_gives_docker_only_the_environment_it_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # F12 of the architect's review of #395 at `60940622`: `containers.py`'s
    # docker commands (the image's id, the build, the check that images are
    # built) got the host's whole environment, keys included. They get what
    # the docker CLI reads, as an attempt's containers do, and nothing else.
    import json
    import sys

    from callgate_bench import containers

    seen = tmp_path / "environment.jsonl"
    docker = tmp_path / "docker"
    docker.write_text(
        f"#!{sys.executable}\n"
        "import hashlib, json, os, sys\n"
        f"open({str(seen)!r}, 'a').write(json.dumps(sorted(os.environ)) + '\\n')\n"
        "print('sha256:' + hashlib.sha256(b'x').hexdigest())\n"
    )
    docker.chmod(0o755)
    monkeypatch.setenv("CALLGATE_BENCH_NOT_FOR_DOCKER", "a value docker never needs")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-not-for-docker")
    monkeypatch.setenv("DOCKER_HOST", "unix:///nowhere/docker.sock")
    containers.image_id(str(docker), "callgate-bench/x:1")
    assert containers.missing_images(str(docker), ["callgate-bench/x:1"]) == []
    for line in seen.read_text().splitlines():
        names = set(json.loads(line))
        assert "CALLGATE_BENCH_NOT_FOR_DOCKER" not in names, sorted(names)
        assert "ANTHROPIC_API_KEY" not in names, sorted(names)
        assert {"PATH", "HOME", "DOCKER_HOST"} <= names, sorted(names)
