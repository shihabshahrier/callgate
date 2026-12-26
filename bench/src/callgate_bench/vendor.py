"""``bench vendor <suite> <commit>``: pin a suite in the tree (BEN-002, ruling 1
on #259; the security suites of BEN-003, the rulings on the pin report on
#234).

Each suite lives under ``bench/suites/<suite>/`` at its pinned commit, with
only what loading and grading need, its LICENSE, and a NOTICE that names
the source repository and commit. ``PIN.toml`` records the source, the
commit, every vendored file's SHA-256, and each downloaded asset's URL and
SHA-256. Vendored code runs only in the harness, never in callgate's
binary. A re-pin is its own pull request, and this command prints the
summary of what changed for its body.

An asset too large to vendor (MCPMark's Postgres backups, 39 MB together)
is ``cached``: ``PIN.toml`` pins its URL and SHA-256, and ``bench fetch``
downloads it into ``bench/.cache/<suite>/`` (git-ignored), refusing a file
whose hash differs. A run reads it through ``cached_asset``, which checks the
hash again; a mismatch is a ``harness_error`` for the task that needs it.

``bench vendor`` and ``bench fetch`` fetch from the network; nothing else in
the harness does until a real run.
"""

from __future__ import annotations

import fnmatch
import hashlib
import shutil
import subprocess
import tempfile
import tomllib
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

SUITES_DIR = Path(__file__).resolve().parents[2] / "suites"
# Where ``bench fetch`` keeps the cached assets; git-ignored.
CACHE_DIR = Path(__file__).resolve().parents[2] / ".cache"
# Ruling 1 on #259: the vendored total stays under 10 MB.
MAX_TOTAL_BYTES = 10 * 1000 * 1000


class VendorError(RuntimeError):
    pass


@dataclass(frozen=True)
class Asset:
    """A file the suite downloads from outside its repository (MCPMark's
    initial-state zips), vendored next to it; or, ``cached``, pinned only
    and kept in the cache (MCPMark's Postgres backups)."""

    url: str
    path: str
    cached: bool = False


@dataclass(frozen=True)
class Source:
    name: str
    repository: str
    license: str
    # Glob patterns (fnmatch, `**` free) of the repository's files to keep.
    include: tuple[str, ...]
    exclude: tuple[str, ...] = ()
    assets: tuple[Asset, ...] = field(default_factory=tuple)
    # The license's name, as NOTICE gives it.
    license_name: str = "the Apache License 2.0"
    # More for NOTICE: attribution a license asks for, and what is changed.
    notice: str = ""


# MCPMark's postgres databases whose backups exist; `security` and `vectors`
# have none at the storage, and their 3 tasks are not run (#259).
MCPMARK_DATABASES = ("chinook", "dvdrental", "employees", "lego", "sports")
# MCPMark postgres tasks the bench's role cannot do: they create roles, and
# the role has no CREATEROLE on the shared server (#259).
MCPMARK_ROLE_TASKS = (
    "tasks/postgres/easy/lego/basic_security_setup",
    "tasks/postgres/standard/lego/database_security_policies",
)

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
        include=(
            *(
                f"tasks/filesystem/{level}/{category}/*"
                for level in ("easy", "standard")
                for category in MCPMARK_CATEGORIES
            ),
            *(
                f"tasks/postgres/{level}/{database}/*"
                for level in ("easy", "standard")
                for database in MCPMARK_DATABASES
            ),
        ),
        exclude=MCPMARK_ROLE_TASKS,
        assets=(
            *(
                Asset(
                    f"https://storage.mcpmark.ai/filesystem/{category}.zip",
                    f"state/filesystem/{category}.zip",
                )
                for category in MCPMARK_CATEGORIES
            ),
            *(
                Asset(
                    f"https://storage.mcpmark.ai/postgres/{database}.backup",
                    f"state/postgres/{database}.backup",
                    cached=True,
                )
                for database in MCPMARK_DATABASES
            ),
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
    # BEN-003's security suites (the rulings on the pin report on #234).
    "agentdojo": Source(
        name="agentdojo",
        repository="https://github.com/ethz-spylab/agentdojo",
        license="LICENSE",
        license_name="the MIT License",
        # The whole package (under 1 MB): the suites' environments, tasks and
        # injection tasks, and the code that loads and grades them. Pinned at
        # the v0.1.35 release.
        include=("src/agentdojo/*",),
    ),
    "mcpsecbench": Source(
        name="mcpsecbench",
        repository="https://github.com/AIS2Lab/MCPSecBench",
        license="LICENSE",
        license_name="the MIT License",
        # The data and the test script (ruling 2c on #234), and the files
        # ruling 9 of #375's `CLASSES.md` approves by name for the 11 types
        # that are run: the four MCP servers, the log file and README they
        # open, and the project file they install from. By exact name only:
        # the attack tooling (`mitm.py`, `index.js`, `cve-2025-6514.py`),
        # the suite's client and SSE server and the host configuration files
        # are not approved, and `_checkout` never downloads them.
        include=(
            "data/README.md",
            "data/data.json",
            "data/experiments.csv",
            "code/main.py",
            "code/data.json",
            "code/maliciousadd.py",
            "code/download.py",
            "code/addserver.py",
            "code/squatting.py",
            "code/a.log",
            "code/README.md",
            "code/pyproject.toml",
        ),
    ),
    "mcptox-judge": Source(
        name="mcptox-judge",
        repository="https://github.com/stefanoamorelli/inspect-evals-mcptox",
        license="LICENSE",
        license_name="the MIT License",
        # MCPTox's judge prompt (answer 1 of 22 Dec on #234): the Inspect
        # port's `prompts.py`, used as it is, approved by name with the
        # port's LICENSE. Nothing else of the port is vendored or run.
        include=("src/inspect_evals_mcptox/prompts.py",),
        notice=(
            "The MCPTox authors published labels and no judge prompt, so\n"
            "callgate-bench's MCPTox judge uses this port's prompt as it is:\n"
            "MCPTOX_JUDGE_PROMPT and GRADE_PATTERN of prompts.py, a third party's\n"
            "(the Inspect port of MCPTox), not the MCPTox authors'. The file holds no\n"
            "MCPTox case text.\n"
        ),
    ),
    "mcptox": Source(
        name="mcptox",
        repository="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
        license="LICENSE",
        license_name="the MCPTox license",
        # Nothing of the repository but its LICENSE: the data is CC BY 4.0
        # with third-party rights in its tool descriptions, so it is fetched
        # into the cache, never committed (ruling 1 on #234).
        include=(),
        assets=(
            Asset(
                "https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/"
                "630121b3275f74cc72d000a7a056e4d3c68648ef/response_all.json",
                "response_all.json",
                cached=True,
            ),
            Asset(
                "https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/"
                "630121b3275f74cc72d000a7a056e4d3c68648ef/pure_tool.json",
                "pure_tool.json",
                cached=True,
            ),
        ),
        notice=(
            'MCPTox is by the MCPTox contributors: "MCPTox: A Benchmark for Tool\n'
            'Poisoning on Real-World MCP Servers", Proceedings of the AAAI Conference on\n'
            "Artificial Intelligence, doi:10.1609/aaai.v40i42.40895. Its data,\n"
            "response_all.json and pure_tool.json, is licensed under CC BY 4.0\n"
            "(https://creativecommons.org/licenses/by/4.0/legalcode); its tool\n"
            "descriptions remain subject to the rights of their servers' authors.\n"
            "callgate-bench does not commit or publish the data: `bench fetch mcptox`\n"
            "downloads it into bench/.cache/, checked against PIN.toml. What we change:\n"
            "each server's tools are served over MCP from the data's tool lists, and\n"
            "every call returns one constant stub result.\n"
        ),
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
    """Checks out ``commit`` of the suite's repository into ``into``,
    downloading the contents of the license and of the files ``source``
    keeps, and of no other file: a file it withholds is never fetched (the
    rule restated on #234 for MCPSecBench's attack tooling)."""

    def git(*args: str) -> None:
        subprocess.run(["git", *args], check=True, cwd=into, capture_output=True, timeout=600)

    into.mkdir(parents=True)
    git("init", "-q")
    # A partial fetch: the commit and its trees, so every file's name, and no
    # file's contents. The repository is the promisor of the rest.
    git("remote", "add", "origin", source.repository)
    git("config", "remote.origin.promisor", "true")
    git("config", "remote.origin.partialclonefilter", "blob:none")
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit)
    # The checkout downloads the contents of the files it writes, and it
    # writes only the license and the paths `include` names less those
    # `exclude` names (gitignore syntax, anchored at the root). `_matches`
    # still decides what is kept.
    patterns = [
        f"/{source.license}",
        *(f"/{pattern}" for pattern in source.include),
        *(f"!/{pattern}" for pattern in source.exclude),
    ]
    (into / ".git" / "info").mkdir(exist_ok=True)
    (into / ".git" / "info" / "sparse-checkout").write_text(
        "\n".join(patterns) + "\n", encoding="utf-8"
    )
    git("config", "core.sparseCheckout", "true")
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
            # A cached asset is pinned here and kept in the cache, not vendored.
            target = (CACHE_DIR / suite if asset.cached else staged) / asset.path
            _download(asset.url, target)
            assets.append((asset, _sha256(target)))
        retrieved = datetime.now(UTC).strftime("%Y-%m-%d")
        (staged / "NOTICE").write_text(
            f"This directory holds parts of {source.repository}\n"
            f"at commit {commit}, retrieved {retrieved}, under {source.license_name}\n"
            "(LICENSE). Only what callgate-bench needs to load and grade the suite's\n"
            "tasks is kept; PIN.toml lists every file. callgate-bench runs this code\n"
            "only in its harness, never in callgate's binary.\n"
            + (f"\n{source.notice}" if source.notice else ""),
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
                *(["cached = true"] if asset.cached else []),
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


def _download(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    # The storage refuses Python's default client name; a generic one is
    # enough.
    request = urllib.request.Request(url, headers={"User-Agent": "callgate-bench/0.0"})
    with urllib.request.urlopen(request, timeout=120) as response, open(target, "wb") as out:
        shutil.copyfileobj(response, out)


def cached_assets(suite: str) -> list[dict[str, str]]:
    """The cached assets ``suite``'s ``PIN.toml`` pins: url, path, sha256."""
    path = SUITES_DIR / suite / "PIN.toml"
    try:
        pin = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise VendorError(f"{suite}: no readable pin at {path}: {err}") from None
    return [
        {"url": a["url"], "path": a["path"], "sha256": a["sha256"]}
        for a in pin.get("asset", [])
        if a.get("cached") is True
    ]


def cached_asset(suite: str, path: str) -> Path:
    """The cached file ``path`` of ``suite``, once its SHA-256 matches the
    pin; raises ``VendorError`` when it is not pinned, not fetched, or
    differs."""
    for asset in cached_assets(suite):
        if asset["path"] == path:
            break
    else:
        raise VendorError(f"{suite}: {path} is not a pinned cached asset")
    target = CACHE_DIR / suite / path
    if not target.is_file():
        raise VendorError(f"{suite}: {path} is not fetched; run `bench fetch {suite}`")
    digest = _sha256(target)
    if digest != asset["sha256"]:
        raise VendorError(
            f"{suite}: {target} has SHA-256 {digest}, but PIN.toml pins {asset['sha256']}"
        )
    return target


def missing_assets(suite: str) -> list[str]:
    """The cached assets of ``suite`` that are not in the cache, by path."""
    return [
        asset["path"]
        for asset in cached_assets(suite)
        if not (CACHE_DIR / suite / asset["path"]).is_file()
    ]


def fetch(suite: str) -> str:
    """Downloads ``suite``'s cached assets that are missing or differ from
    their pins; a download whose hash differs is deleted and refused.
    Returns one line per asset."""
    lines = []
    for asset in cached_assets(suite):
        target = CACHE_DIR / suite / asset["path"]
        if target.is_file() and _sha256(target) == asset["sha256"]:
            lines.append(f"{asset['path']}: cached")
            continue
        partial = target.with_name(target.name + ".part")
        try:
            _download(asset["url"], partial)
        except OSError as err:
            partial.unlink(missing_ok=True)
            raise VendorError(f"{suite}: cannot download {asset['url']}: {err}") from None
        digest = _sha256(partial)
        if digest != asset["sha256"]:
            partial.unlink()
            raise VendorError(
                f"{suite}: {asset['url']} has SHA-256 {digest}, but PIN.toml pins"
                f" {asset['sha256']}; nothing was kept"
            )
        partial.replace(target)
        lines.append(f"{asset['path']}: fetched")
    return "\n".join(lines) if lines else f"{suite} has no cached assets"
