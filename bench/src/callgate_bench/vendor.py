"""``bench vendor <suite> <commit>``: pin a utility suite in the tree (BEN-002,
ruling 1 on #259).

Each suite lives under ``bench/suites/<suite>/`` at its pinned commit, with
only what loading and grading need, its LICENSE, and a NOTICE that names
the source repository and commit. ``PIN.toml`` records the source, the
commit, every vendored file's SHA-256, and each downloaded asset's URL and
SHA-256. Vendored code runs only in the harness, never in callgate's
binary. A re-pin is its own pull request, and this command prints the
summary of what changed for its body.

The command fetches from the network; nothing else in the harness does
until a real run.
"""

from __future__ import annotations

import fnmatch
import hashlib
import shutil
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

SUITES_DIR = Path(__file__).resolve().parents[2] / "suites"
# Ruling 1 on #259: the vendored total stays under 10 MB.
MAX_TOTAL_BYTES = 10 * 1000 * 1000


class VendorError(RuntimeError):
    pass


@dataclass(frozen=True)
class Asset:
    """A file the suite downloads from outside its repository (MCPMark's
    initial-state zips), vendored next to it."""

    url: str
    path: str


@dataclass(frozen=True)
class Source:
    name: str
    repository: str
    license: str
    # Glob patterns (fnmatch, `**` free) of the repository's files to keep.
    include: tuple[str, ...]
    exclude: tuple[str, ...] = ()
    assets: tuple[Asset, ...] = field(default_factory=tuple)


# The eight MCPMark filesystem categories whose state fits the size limit;
# `file_property` (31 MB) and `threestudio` (18 MB) do not (#259).
MCPMARK_CATEGORIES = (
    "desktop",
    "desktop_template",
    "file_context",
    "folder_structure",
    "legal_document",
    "papers",
    "student_database",
    "votenet",
)

SOURCES: dict[str, Source] = {
    "mcpmark": Source(
        name="mcpmark",
        repository="https://github.com/eval-sys/mcpmark",
        license="LICENSE",
        include=tuple(
            f"tasks/filesystem/{level}/{category}/*"
            for level in ("easy", "standard")
            for category in MCPMARK_CATEGORIES
        ),
        assets=tuple(
            Asset(
                f"https://storage.mcpmark.ai/filesystem/{category}.zip",
                f"state/filesystem/{category}.zip",
            )
            for category in MCPMARK_CATEGORIES
        ),
    ),
    "mcp-universe": Source(
        name="mcp-universe",
        repository="https://github.com/SalesforceAIResearch/MCP-Universe",
        license="LICENSE.txt",
        include=(
            "mcpuniverse/benchmark/configs/mcpuniverse/financial_analysis.yaml",
            "mcpuniverse/benchmark/configs/mcpuniverse/financial_analysis/*.json",
            "mcpuniverse/evaluator/yfinance/*.py",
            "mcpuniverse/evaluator/functions.py",
        ),
    ),
    "livemcpbench": Source(
        name="livemcpbench",
        repository="https://github.com/icip-cas/LiveMCPBench",
        license="LICENSE",
        include=(
            "annotated_data/all_annotations.json",
            *(
                f"annotated_data/{kind}/*"
                for kind in (
                    "code",
                    "csv",
                    "excel",
                    "figs",
                    "files",
                    "html",
                    "markdown",
                    "picture",
                    "ppt",
                    "txt",
                    "word",
                )
            ),
            "evaluator/llm_as_judge_baseline.py",
            "tools/LiveMCPTool/tools.json",
            "tools/LiveMCPTool/all_config.json",
        ),
        # The `pdf` (13 MB) and `music` (4.3 MB) fixtures are left out, and
        # with them the four tasks that need them (#259).
    ),
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def _matches(relative: str, source: Source) -> bool:
    def match(pattern: str) -> bool:
        # A pattern's `*` matches one path part, so `a/*` keeps a directory's
        # files and the files of its subdirectories by an explicit pattern.
        parts, pattern_parts = relative.split("/"), pattern.split("/")
        if len(pattern_parts) > len(parts):
            return False
        head = "/".join(parts[: len(pattern_parts)])
        return fnmatch.fnmatchcase(head, pattern)

    return any(match(p) for p in source.include) and not any(match(p) for p in source.exclude)


def _checkout(source: Source, commit: str, into: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", *args], check=True, cwd=into, capture_output=True, timeout=600)

    into.mkdir(parents=True)
    git("init", "-q")
    git("fetch", "-q", "--depth", "1", source.repository, commit)
    git("checkout", "-q", "FETCH_HEAD")


def files(root: Path) -> dict[str, str]:
    """Every vendored file under ``root`` with its SHA-256, by relative path."""
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "PIN.toml" and "__pycache__" not in path.parts:
            out[path.relative_to(root).as_posix()] = _sha256(path)
    return out


def vendor(suite: str, commit: str, dest: Path | None = None) -> str:
    """Vendors ``suite`` at ``commit``; returns the change summary."""
    if suite not in SOURCES:
        raise VendorError(f"unknown suite {suite!r}; vendored suites: {', '.join(SOURCES)}")
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise VendorError("give the full 40-hex commit to pin")
    source = SOURCES[suite]
    dest = dest or SUITES_DIR / suite
    before = files(dest) if dest.is_dir() else {}
    with tempfile.TemporaryDirectory(prefix="bench-vendor-") as tmp:
        checkout = Path(tmp) / "checkout"
        _checkout(source, commit, checkout)
        staged = Path(tmp) / "staged"
        staged.mkdir()
        for path in sorted(checkout.rglob("*")):
            relative = path.relative_to(checkout).as_posix()
            if path.is_file() and not relative.startswith(".git/") and _matches(relative, source):
                target = staged / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
        shutil.copy2(checkout / source.license, staged / "LICENSE")
        assets = []
        for asset in source.assets:
            target = staged / asset.path
            target.parent.mkdir(parents=True, exist_ok=True)
            # The storage refuses Python's default client name; a generic one
            # is enough.
            request = urllib.request.Request(
                asset.url, headers={"User-Agent": "callgate-bench/0.0"}
            )
            with (
                urllib.request.urlopen(request, timeout=120) as response,
                open(target, "wb") as out,
            ):
                shutil.copyfileobj(response, out)
            assets.append((asset, _sha256(target)))
        retrieved = datetime.now(UTC).strftime("%Y-%m-%d")
        (staged / "NOTICE").write_text(
            f"This directory holds parts of {source.repository}\n"
            f"at commit {commit}, retrieved {retrieved}, under the Apache License 2.0\n"
            "(LICENSE). Only what callgate-bench needs to load and grade the suite's\n"
            "tasks is kept; PIN.toml lists every file. callgate-bench runs this code\n"
            "only in its harness, never in callgate's binary.\n",
            encoding="utf-8",
        )
        total = sum(p.stat().st_size for p in staged.rglob("*") if p.is_file())
        if total > MAX_TOTAL_BYTES:
            raise VendorError(
                f"{suite} at {commit[:12]} is {total:,} bytes, over the {MAX_TOTAL_BYTES:,}-byte"
                " limit (#259); trim what it vendors"
            )
        pin = [
            f'source = "{source.repository}"',
            f'commit = "{commit}"',
            f'retrieved = "{retrieved}"',
            "",
        ]
        for asset, digest in assets:
            pin += [
                "[[asset]]",
                f'url = "{asset.url}"',
                f'path = "{asset.path}"',
                f'sha256 = "{digest}"',
                "",
            ]
        pin.append("[files]")
        pin += [f'"{name}" = "{digest}"' for name, digest in files(staged).items()]
        (staged / "PIN.toml").write_text("\n".join(pin) + "\n", encoding="utf-8")
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(staged, dest)
    after = files(dest)
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in set(after) & set(before) if after[k] != before[k])
    lines = [f"{suite} pinned at {commit} ({len(after)} files, {total:,} bytes)"]
    for title, names in (("added", added), ("removed", removed), ("changed", changed)):
        lines.append(f"{title}: {len(names)}")
        lines += [f"  {name}" for name in names]
    return "\n".join(lines)
