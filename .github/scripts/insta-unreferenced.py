"""Fail when a committed snapshot was asserted by no test shard (#534).

Usage: insta-unreferenced.py <repository> <references-file>...

`cargo insta test --unreferenced=reject` fails a run that leaves a
committed snapshot unasserted. With the tests split over shards, each
shard's insta appends every snapshot it asserts to the file
INSTA_SNAPSHOT_REFERENCES_FILE names (absolute paths, one per line, repeated
for each assertion). This reads every shard's file and lists each `.snap`
file git tracks that none names. Exit 0 when there is none, 1 when there is
one, 2 when no references file was given or one cannot be read: a shard
that wrote nothing still leaves its file, empty.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).resolve()
    referenced: set[Path] = set()
    for name in sys.argv[2:]:
        try:
            lines = Path(name).read_text().splitlines()
        except OSError as error:
            print(f"insta-unreferenced: cannot read {name}: {error}", file=sys.stderr)
            return 2
        referenced.update(Path(line).resolve() for line in lines if line.strip())
    tracked = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.snap"],
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    committed = sorted(root / name.decode() for name in tracked if name)
    unreferenced = [path for path in committed if path.resolve() not in referenced]
    if unreferenced:
        print(f"{len(unreferenced)} committed snapshots are asserted by no test:")
        for path in unreferenced:
            print(f"  {path.relative_to(root)}")
        print("Remove each with its test, or run the test that asserts it.")
        return 1
    print(f"{len(committed)} committed snapshots, each asserted by a test.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
