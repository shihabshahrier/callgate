"""Write .config/nextest.toml without its setup scripts, for a CI test shard (#534).

Usage: nextest-shard-config.py <nextest.toml> <out.toml>

nextest runs setup scripts in every profile, from an archive too, and the
scripts in .config/nextest.toml run `cargo build`. A shard runs the build
job's archive, which already holds the binaries they build, so it passes
`--config-file <out.toml>` with this copy: the same profiles, setting for
setting, without the `[scripts.*]` tables, the profiles' `[[...scripts]]`
lists and the `setup-scripts` feature. Written here, as the job starts, the
copy cannot drift from the file. A file this cannot split (a setup script
written inline, for one) is an error, and nothing is written.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

HEADER = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$")
EXPERIMENTAL = re.compile(r"^\s*experimental\s*=")


def dropped(section: str) -> bool:
    parts = section.split(".")
    return parts[0] == "scripts" or (
        len(parts) == 3 and parts[0] == "profile" and parts[2] == "scripts"
    )


def split(text: str) -> str:
    features = tomllib.loads(text).get("experimental", [])
    kept_features = [f for f in features if f != "setup-scripts"]
    out: list[str] = []
    skipping = False
    for line in text.splitlines():
        header = HEADER.match(line)
        if header:
            skipping = dropped(header.group(1))
        if skipping:
            continue
        if EXPERIMENTAL.match(line):
            if kept_features:
                out.append("experimental = [" + ", ".join(f'"{f}"' for f in kept_features) + "]")
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def check(text: str) -> None:
    config = tomllib.loads(text)
    left = []
    if "scripts" in config:
        left.append("scripts")
    left += [f"profile.{n}.scripts" for n, p in config.get("profile", {}).items() if "scripts" in p]
    if "setup-scripts" in config.get("experimental", []):
        left.append("experimental setup-scripts")
    if left:
        raise SystemExit(f"nextest-shard-config: a setup script is still there: {', '.join(left)}")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    text = split(source.read_text())
    check(text)
    target.write_text(text)


if __name__ == "__main__":
    main()
