"""Pins LiveMCPBench's 69 verified servers for its image (BEN-002, #233).

A maintainer's tool, not part of a run. LiveMCPBench starts each server with
``npx -y <package>``, ``uvx <package>`` or ``uv``, most of them unversioned or
``@latest``: whatever the registry held when an agent ran. This pins each to
the newest release published before LIVEMCPBENCH_DATE, the date of the commit
``bench/suites/livemcpbench/PIN.toml`` vendors, so the image holds what the
suite ran with then; a version the upstream command names is kept as named.

    python3 -I containers/livemcpbench/servers/resolve.py pin
        reads the suite's all_config.json and the registries; writes servers.json
    python3 -I containers/livemcpbench/servers/resolve.py lock
        from servers.json: package.json and package-lock.json (npm), and
        py/<server>.in and py/<server>.txt with hashes (uv pip compile)

Both run from ``bench/``. ``pin`` reads registry.npmjs.org, pypi.org and
api.github.com (public metadata, no key); ``lock`` runs ``npm`` and ``uv``.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]
CONFIG = BENCH / "suites/livemcpbench/tools/LiveMCPTool/all_config.json"
SERVERS = HERE / "servers.json"
# The committer date of LiveMCPBench 36a51a1065dd (bench/suites/livemcpbench/PIN.toml).
LIVEMCPBENCH_DATE = "2025-12-18T12:17:13Z"
# The image's Python, then the later one a server may need.
PYTHONS = ("3.12", "3.13")
PLATFORM = "x86_64-unknown-linux-gnu"
# A stable release: digits and dots only.
STABLE = re.compile(r"^\d+(\.\d+)*$")


def _cutoff() -> datetime:
    return datetime.fromisoformat(LIVEMCPBENCH_DATE.replace("Z", "+00:00"))


def _get(url: str) -> object:
    request = urllib.request.Request(url, headers={"User-Agent": "callgate-bench-resolve"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def _when(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def npm_version(package: str, wanted: str | None) -> tuple[str, dict]:
    """The version to pin and its manifest: ``wanted`` when it is a version,
    else the newest stable release published before the cutoff."""
    meta = _get("https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@"))
    if wanted and wanted != "latest":
        return wanted, meta["versions"][wanted]
    times = meta["time"]
    candidates = [
        v
        for v in meta["versions"]
        if STABLE.match(v) and v in times and _when(times[v]) <= _cutoff()
    ]
    if not candidates:
        raise SystemExit(f"{package}: no stable release before {LIVEMCPBENCH_DATE}")
    best = max(candidates, key=lambda v: tuple(int(p) for p in v.split(".")))
    return best, meta["versions"][best]


def npm_bin(package: str, manifest: dict) -> str:
    """The bin ``npx <package>`` runs: the only one, or the one named after
    the package."""
    bins = manifest.get("bin")
    unscoped = package.rsplit("/", 1)[-1]
    if isinstance(bins, str):
        return unscoped
    if not bins:
        raise SystemExit(f"{package}: no bin")
    if len(bins) == 1:
        return next(iter(bins))
    if unscoped in bins:
        return unscoped
    raise SystemExit(f"{package}: which bin of {sorted(bins)}?")


def pypi_version(package: str, wanted: str | None) -> str:
    if wanted and wanted != "latest":
        return wanted
    meta = _get(f"https://pypi.org/pypi/{package}/json")
    candidates = []
    for version, files in meta["releases"].items():
        if not STABLE.match(version) or not files:
            continue
        if any(f.get("yanked") for f in files):
            continue
        first = min(_when(f["upload_time_iso_8601"]) for f in files)
        if first <= _cutoff():
            candidates.append(version)
    if not candidates:
        raise SystemExit(f"{package}: no stable release before {LIVEMCPBENCH_DATE}")
    return max(candidates, key=lambda v: tuple(int(p) for p in v.split(".")))


def github_commit(repo: str) -> str:
    """The commit of ``repo``'s default branch at the cutoff."""
    commits = _get(
        f"https://api.github.com/repos/{repo}/commits?until={LIVEMCPBENCH_DATE}&per_page=1"
    )
    return commits[0]["sha"]


def _split_npm(spec: str) -> tuple[str, str | None]:
    """``@scope/name@1.2`` to (``@scope/name``, ``1.2``)."""
    at = spec.rfind("@")
    if at > 0:
        return spec[:at], spec[at + 1 :]
    return spec, None


def _split_py(spec: str) -> tuple[str, str | None]:
    for separator in ("==", "@"):
        if separator in spec:
            name, version = spec.split(separator, 1)
            return name, version
    return spec, None


def parse(name: str, command: str, args: list[str]) -> dict:
    """One upstream command as what to install and what to run."""
    if command == "npx":
        rest = [a for a in args if a not in ("-y", "--yes")]
        spec, run_args = rest[0], rest[1:]
        if spec.startswith("github:"):
            repo = spec.removeprefix("github:")
            return {"kind": "npm-git", "repo": repo, "args": run_args}
        package, version = _split_npm(spec)
        return {"kind": "npm", "package": package, "version": version, "args": run_args}
    if command == "uvx":
        rest = list(args)
        source = None
        extra: list[str] = []
        while rest and rest[0].startswith("-"):
            flag = rest.pop(0)
            if flag == "--from":
                source = rest.pop(0)
            elif flag == "--with":
                extra.append(rest.pop(0))
            elif flag == "-n":
                continue
            else:
                raise SystemExit(f"{name}: uvx flag {flag}")
        target = rest.pop(0)
        if source is None:
            package, version = _split_py(target)
            entry = package
        else:
            package, version = _split_py(source)
            entry = target
        if package.startswith("git+https://github.com/"):
            repo = package.removeprefix("git+https://github.com/").removesuffix(".git")
            return {"kind": "py-git", "repo": repo, "entry": entry, "with": extra, "args": rest}
        return {
            "kind": "py",
            "package": package,
            "version": version,
            "entry": entry,
            "with": extra,
            "args": rest,
        }
    if command == "uv":
        if args[:2] == ["run", "--with"]:
            package, entry, *rest = args[2:]
            return {
                "kind": "py",
                "package": package,
                "version": None,
                "entry": entry,
                "with": [],
                "args": rest,
            }
        if args[:2] == ["tool", "run"]:
            package, *rest = args[2:]
            return {
                "kind": "py",
                "package": package,
                "version": None,
                "entry": package,
                "with": [],
                "args": rest,
            }
    raise SystemExit(f"{name}: cannot read {command} {args}")


def pin() -> None:
    entries = json.loads(CONFIG.read_text(encoding="utf-8"))
    servers = {}
    for entry in entries:
        for name, server in entry["config"]["mcpServers"].items():
            spec = parse(name, server["command"], [str(a) for a in server.get("args") or ()])
            spec["upstream"] = [server["command"], *map(str, server.get("args") or ())]
            spec["env"] = server.get("env") or {}
            if spec["kind"] == "npm":
                spec["version"], manifest = npm_version(spec["package"], spec["version"])
                spec["bin"] = npm_bin(spec["package"], manifest)
            elif spec["kind"] == "npm-git":
                spec["commit"] = github_commit(spec["repo"])
            elif spec["kind"] == "py":
                spec["version"] = pypi_version(spec["package"], spec["version"])
            elif spec["kind"] == "py-git":
                spec["commit"] = github_commit(spec["repo"])
            servers[name] = spec
            print(
                name,
                spec.get("package") or spec.get("repo"),
                spec.get("version") or spec.get("commit"),
                file=sys.stderr,
            )
    SERVERS.write_text(json.dumps(servers, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _requirement(spec: dict) -> list[str]:
    if spec["kind"] == "py-git":
        return [
            f"{spec['entry']} @ git+https://github.com/{spec['repo']}@{spec['commit']}",
            *spec["with"],
        ]
    return [f"{spec['package']}=={spec['version']}", *spec["with"]]


def lock() -> None:
    servers = json.loads(SERVERS.read_text(encoding="utf-8"))
    dependencies = {}
    for spec in servers.values():
        if spec["kind"] == "npm":
            dependencies[spec["package"]] = spec["version"]
        elif spec["kind"] == "npm-git":
            dependencies[spec["repo"].rsplit("/", 1)[-1]] = (
                f"github:{spec['repo']}#{spec['commit']}"
            )
    package = {
        "name": "callgate-bench-livemcpbench-servers",
        "private": True,
        "description": "LiveMCPBench 36a51a1's npm servers, pinned by resolve.py",
        "dependencies": dict(sorted(dependencies.items())),
    }
    (HERE / "package.json").write_text(json.dumps(package, indent=2) + "\n", encoding="utf-8")
    subprocess.run(
        [
            "npm",
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            f"--before={LIVEMCPBENCH_DATE}",
        ],
        cwd=HERE,
        check=True,
    )
    py = HERE / "py"
    py.mkdir(exist_ok=True)
    for name, spec in sorted(servers.items()):
        if spec["kind"] not in ("py", "py-git"):
            continue
        source = py / f"{name}.in"
        source.write_text("\n".join(_requirement(spec)) + "\n", encoding="utf-8")
        # The image's Python, unless the server needs a later one.
        for python in PYTHONS:
            done = subprocess.run(
                [
                    "uv",
                    "pip",
                    "compile",
                    "--quiet",
                    "--generate-hashes",
                    "--python-platform",
                    PLATFORM,
                    "--python-version",
                    python,
                    "--exclude-newer",
                    LIVEMCPBENCH_DATE,
                    "--output-file",
                    str(py / f"{name}.txt"),
                    str(source),
                ],
                check=False,
            )
            if done.returncode == 0:
                spec["python"] = python
                break
        else:
            raise SystemExit(f"{name}: no Python of {PYTHONS} resolves")
    SERVERS.write_text(json.dumps(servers, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    {"pin": pin, "lock": lock}[sys.argv[1]]()
