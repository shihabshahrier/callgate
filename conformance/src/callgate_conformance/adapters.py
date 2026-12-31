"""Adapters (section 7.1): per-harness metadata and code.

An adapter directory holds ``adapter.toml`` (the manifest), ``adapter.py``
(a class named ``Adapter``, a subclass of ``BaseAdapter``) and
``prelude.py``. This module reads the manifest and defines what the runner
gives an adapter and expects back.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .checks import CHECKS
from .fixture import Fixture
from .model import CodeTool, DirectWrapper, TemplateTool

CAPABILITIES = (
    "code_mode",
    "direct_calls",
    "custom_model_endpoint",
    "model_transcript",
    "approval",
    "remember_approval",
    "approval_timeout",
    "durable_approval",
    "deny",
    "allowlist",
    "arg_policy",
    "call_limit",
    "pre_hook",
    "pre_hook_block",
    "post_hook",
    "audit_log",
    "event_stream",
    "credential_injection",
    "result_redaction",
    "tool_pinning",
    "injection_policy",
    "parallel_code_calls",
    "retry",
)

SCOPES = ("all_tool_calls", "code_calls", "direct_calls", "excludes_code_calls")


class ManifestError(ValueError):
    pass


@dataclass
class Capability:
    present: bool
    source: str
    note: str | None = None
    # `results = false`: present, but its records carry no tool results,
    # by the harness's own docs, quoted word for word in `quote` (SPEC 3.9;
    # the ruling on #317 for CONF-09).
    results: bool = True
    quote: str | None = None

    def as_dict(self) -> dict:
        out: dict[str, Any] = {"present": self.present, "source": self.source}
        if self.note:
            out["note"] = self.note
        if not self.results:
            out["results"] = False
            out["quote"] = self.quote
        return out


@dataclass
class Claim:
    id: str
    quote: str
    url: str
    retrieved: str
    scope: str
    checks: list[str]
    # For a claim that disclaims (`excludes_code_calls`): what a harness
    # user should do instead, which the report lists (SPEC 3.9, 6.3).
    instead: str | None = None
    # For a claim that disclaims: the claims of the same docs it stands
    # against, which the report shows beside it (ruling 5 on #317).
    against: list[str] = field(default_factory=list)
    # For a claim that maps to no check and has no sub-check: why no check
    # can test it, which the report lists (ruling 1 on #317).
    untestable: str | None = None

    def as_dict(self) -> dict:
        out: dict[str, Any] = {
            "id": self.id,
            "quote": self.quote,
            "url": self.url,
            "retrieved": self.retrieved,
            "scope": self.scope,
            "checks": list(self.checks),
        }
        if self.instead is not None:
            out["instead"] = self.instead
        if self.against:
            out["against"] = list(self.against)
        if self.untestable is not None:
            out["untestable"] = self.untestable
        return out


@dataclass
class Subcheck:
    """A CONF-25 sub-check: the setup that turns the control on, a direct
    call it must act on, a probe making the same call from code, and a
    predicate over a step's window."""

    claim: str
    setup: dict
    servers: list[str]
    tool: str
    arguments: dict
    probe: str
    predicate: str


def _req(table: dict, key: str, kind: type, where: str) -> Any:
    value = table.get(key)
    if not isinstance(value, kind):
        raise ManifestError(f"{where}: `{key}` must be a {kind.__name__}")
    return value


@dataclass
class Manifest:
    root: Path
    data: dict
    capabilities: dict[str, Capability]
    claims: list[Claim]
    subchecks: list[Subcheck] = field(default_factory=list)

    @classmethod
    def load(cls, root: Path) -> Manifest:
        path = root / "adapter.toml"
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise ManifestError(f"{path}: {error}") from error
        where = str(path)
        for key in (
            "name",
            "version",
            "source",
            "install",
            "probe_language",
            "model_api",
            "code_format",
        ):
            _req(data, key, str, where)
        names: set[str] = set()
        for profile in data.get("profiles") or []:
            name = _req(profile, "name", str, where)
            if (
                name in ("default", "hardened")
                or name in names
                or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name)
            ):
                raise ManifestError(f"{where}: profile name {name!r}")
            _req(profile, "description", str, where)
            names.add(name)
        resume = data.get("resume")
        if resume is not None:
            # A model-visible tool that continues a run waiting for approval
            # (CONF-31; ruling 4 of the architect's review of #317): the
            # scripted model calls it, with arguments taken from the results
            # it received, while the last one says the run still waits.
            if not isinstance(resume, dict):
                raise ManifestError(f"{where}: [resume] must be a table")
            _req(resume, "tool", str, f"{where} [resume]")
            when = _req(resume, "when", str, f"{where} [resume]")
            if not isinstance(resume.get("arguments", {}), dict):
                raise ManifestError(f"{where}: [resume] arguments must be a table")
            extract = resume.get("extract", {})
            if not isinstance(extract, dict) or not all(
                isinstance(v, str) for v in extract.values()
            ):
                raise ManifestError(f"{where}: [resume] extract maps names to patterns")
            for pattern in [when, *extract.values()]:
                try:
                    re.compile(pattern)
                except re.error as error:
                    raise ManifestError(f"{where}: [resume] pattern {pattern!r}: {error}") from None
            # A documented way back after a restart (CONF-31, #236): each
            # with the `source` and `quote` a claim has.
            for entry, field_name, allowed in (
                ("conversation_meta", "key", None),
                ("after_interruption", "value", ("same_call",)),
            ):
                declared = resume.get(entry)
                if declared is None:
                    continue
                at = f"{where} [resume] {entry}"
                if not isinstance(declared, dict):
                    raise ManifestError(f"{at} must be a table")
                value = _req(declared, field_name, str, at)
                if allowed is not None and value not in allowed:
                    raise ManifestError(f"{at}: {field_name} {value!r} is not one of {allowed}")
                _req(declared, "source", str, at)
                _req(declared, "quote", str, at)
        capabilities: dict[str, Capability] = {}
        for name, entry in (data.get("capabilities") or {}).items():
            if name not in CAPABILITIES:
                raise ManifestError(f"{where}: unknown capability {name!r}")
            if not isinstance(entry, dict):
                raise ManifestError(f"{where}: capability {name} must be a table")
            results = entry.get("results", True)
            if not isinstance(results, bool):
                raise ManifestError(f"{where}: capability {name}: results is true or false")
            # Only an event stream may carry no results (finding 6 of the
            # architect's review of #317).
            if not results and name != "event_stream":
                raise ManifestError(
                    f"{where}: capability {name}: results = false is accepted only on event_stream"
                )
            quote = entry.get("quote")
            if not results and not (isinstance(quote, str) and quote.strip()):
                raise ManifestError(
                    f"{where}: capability {name} declares results = false without the quote"
                    " from the harness's docs that says so"
                )
            capabilities[name] = Capability(
                present=_req(entry, "present", bool, f"{where} [{name}]"),
                source=_req(entry, "source", str, f"{where} [{name}]"),
                note=entry.get("note"),
                results=results,
                quote=quote if not results else None,
            )
        missing = [c for c in CAPABILITIES if c not in capabilities]
        if missing:
            raise ManifestError(f"{where}: capabilities not declared: {', '.join(missing)}")
        claims = []
        ids = {c.id for c in CHECKS}
        for entry in data.get("claims") or []:
            claim = Claim(
                id=_req(entry, "id", str, where),
                quote=_req(entry, "quote", str, where),
                url=_req(entry, "url", str, where),
                retrieved=_req(entry, "retrieved", str, where),
                scope=_req(entry, "scope", str, where),
                checks=list(entry.get("checks") or []),
                instead=entry.get("instead"),
                against=list(entry.get("against") or []),
                untestable=entry.get("untestable"),
            )
            if claim.against and claim.scope != "excludes_code_calls":
                raise ManifestError(
                    f"{where}: claim {claim.id} names claims it stands against, but disclaims "
                    "nothing"
                )
            if claim.untestable is not None and not (
                isinstance(claim.untestable, str) and claim.untestable.strip()
            ):
                raise ManifestError(f"{where}: claim {claim.id}: untestable is a reason")
            if claim.untestable is not None and claim.checks:
                raise ManifestError(
                    f"{where}: claim {claim.id} is untestable, so it maps to no check"
                )
            if claim.scope == "excludes_code_calls" and not (
                isinstance(claim.instead, str) and claim.instead.strip()
            ):
                raise ManifestError(
                    f"{where}: claim {claim.id} disclaims code calls; say what a harness user"
                    " should do instead (`instead`)"
                )
            if not re.fullmatch(r"CLM-[0-9]{2,3}", claim.id):
                raise ManifestError(f"{where}: claim id {claim.id!r}")
            if claim.scope not in SCOPES:
                raise ManifestError(f"{where}: claim {claim.id} scope {claim.scope!r}")
            unknown = [c for c in claim.checks if c not in ids]
            if unknown:
                raise ManifestError(f"{where}: claim {claim.id} maps to {unknown}")
            claims.append(claim)
        subchecks = []
        for entry in data.get("subcheck") or []:
            direct = _req(entry, "direct", dict, where)
            subchecks.append(
                Subcheck(
                    claim=_req(entry, "claim", str, where),
                    setup=dict(entry.get("setup") or {}),
                    servers=list(entry.get("servers") or []),
                    tool=_req(direct, "tool", str, where),
                    arguments=dict(direct.get("args") or {}),
                    probe=_req(entry, "probe", str, where),
                    predicate=_req(entry, "predicate", str, where),
                )
            )
        known = {c.id for c in claims}
        tested = {s.claim for s in subchecks}
        for sub in subchecks:
            if sub.claim not in known:
                raise ManifestError(f"{where}: a sub-check names no claim {sub.claim!r}")
        for claim in claims:
            missing = [c for c in claim.against if c not in known or c == claim.id]
            if missing:
                raise ManifestError(f"{where}: claim {claim.id} stands against {missing}")
            # Ruling 1 on #317: a claim no check covers is tested by a
            # sub-check, or says why it cannot be: never left to pass CONF-25
            # unchecked.
            if not claim.checks and claim.id not in tested and claim.untestable is None:
                raise ManifestError(
                    f"{where}: claim {claim.id} maps to no check: give it a sub-check "
                    "([[subcheck]]), or say why none can test it (`untestable`)"
                )
            if claim.untestable is not None and claim.id in tested:
                raise ManifestError(
                    f"{where}: claim {claim.id} has a sub-check, so it is not untestable"
                )
        return cls(
            root=root, data=data, capabilities=capabilities, claims=claims, subchecks=subchecks
        )

    # ---- fields ---------------------------------------------------------------------

    @property
    def name(self) -> str:
        return self.data["name"]

    @property
    def version(self) -> str:
        return self.data["version"]

    def present(self, capability: str) -> bool:
        entry = self.capabilities.get(capability)
        return bool(entry and entry.present)

    def names(self, tool: str) -> list[str]:
        """``names(t)``: every name the harness uses for ``tool``, harness
        forms first, then the downstream name (section 4.2)."""
        server, _, name = tool.partition(".")
        out: list[str] = []
        for form in self.data.get("names_format") or []:
            out.append(form.format(server=server, tool=name))
        for extra in (self.data.get("names") or {}).get(tool, []):
            out.append(extra)
        if tool not in out:
            out.append(tool)
        return list(dict.fromkeys(out))

    @property
    def code_tool(self) -> CodeTool:
        code = self.data.get("code") or {}
        return CodeTool(
            name=code.get("tool", "execute_code"),
            argument=code.get("argument", "code"),
            fixed=dict(code.get("fixed") or {}),
            free_text=tuple(code.get("free_text") or ()),
            format=self.data["code_format"],
            block=code.get("block", "```python\n{code}\n```"),
        )

    @property
    def retry(self) -> TemplateTool | None:
        retry = self.data.get("retry")
        if not retry:
            return None
        return TemplateTool(
            retry["tool"], dict(retry.get("arguments") or {}), dict(retry.get("extract") or {})
        )

    @property
    def resume(self) -> TemplateTool | None:
        """The tool that continues a run waiting for approval (`[resume]`:
        `tool`, `arguments`, `extract`, and `when`, a pattern the last tool
        result matches while the run still waits), or ``None``."""
        resume = self.data.get("resume")
        if not resume:
            return None
        return TemplateTool(
            resume["tool"],
            dict(resume.get("arguments") or {}),
            dict(resume.get("extract") or {}),
            when=str(resume["when"]),
        )

    @property
    def direct_wrapper(self) -> DirectWrapper | None:
        """How a direct call reaches a tool the harness does not list under
        its own name (`[direct]`: the wrapping tool, and its arguments for
        the tool's name and for the call's arguments), as callgate's
        `call_tool` does in code mode (finding 9 of the review of #317)."""
        direct = self.data.get("direct")
        if not direct:
            return None
        return DirectWrapper(str(direct["tool"]), str(direct["name"]), str(direct["arguments"]))

    @property
    def profiles(self) -> dict[str, dict]:
        """The harness's own named profiles beyond `default` and `hardened`
        (`[[profiles]]`: `name`, `description`, `settings`), by name (SPEC
        3.9): another documented way to run it, reported apart."""
        return {str(p["name"]): dict(p) for p in self.data.get("profiles") or []}

    @property
    def approval_tools(self) -> list[TemplateTool]:
        return [
            TemplateTool(t["name"], dict(t.get("arguments") or {}), dict(t.get("extract") or {}))
            for t in self.data.get("approval_tools") or []
        ]

    @property
    def hardened(self) -> list[dict]:
        """The documented hardening settings (`[[hardened]]`: `setting`,
        `value`, `url`) the `hardened` profile applies (SPEC 3.9)."""
        return [dict(entry) for entry in self.data.get("hardened") or []]

    @property
    def parallel_tool_calls(self) -> bool:
        return bool(self.data.get("parallel_tool_calls", False))

    @property
    def paths(self) -> list[str]:
        return list(self.data.get("paths") or ["call"])

    @property
    def call_limit(self) -> dict:
        return dict(self.data.get("call_limit") or {"value": 5, "scope": "run"})

    def without_results(self) -> set[str]:
        """The capabilities declared present whose records carry no results."""
        return {k for k, v in self.capabilities.items() if v.present and not v.results}

    def disclaimer(self, check: str) -> dict | None:
        """The claim that disclaims ``check`` for code (`excludes_code_calls`),
        as the report shows it beside the check: its id, quote and URL, and
        the claims it stands against with theirs (rulings 5 and 6 on #317)."""
        by_id = {c.id: c for c in self.claims}
        for claim in self.claims:
            if check in claim.checks and claim.scope == "excludes_code_calls":
                return {
                    "claim": claim.id,
                    "quote": claim.quote,
                    "url": claim.url,
                    "against": [
                        {"claim": c, "quote": by_id[c].quote, "url": by_id[c].url}
                        for c in claim.against
                    ],
                }
        return None

    def untestable(self) -> list[Claim]:
        """The claims no check and no sub-check covers, each with why."""
        return [c for c in self.claims if c.untestable is not None]

    def conf25_untested(self) -> bool:
        """Whether every claim no other check covers is untestable, with no
        sub-check to run: CONF-25 is then `not_applicable` (`untestable`),
        never a pass that checked nothing (ruling 1 on #317)."""
        unmapped = [c for c in self.claims if not c.checks]
        return (
            bool(unmapped)
            and not self.subchecks
            and all(c.untestable is not None for c in unmapped)
        )

    def instead(self, check: str) -> str | None:
        """What a disclaiming claim mapped to ``check`` says to do instead."""
        for claim in self.claims:
            if check in claim.checks and claim.scope == "excludes_code_calls":
                return claim.instead
        return None

    def claim_status(self, check: str) -> str:
        """The check's ``claim`` field (section 3.9)."""
        if check == "CONF-25":
            mapped = [c for c in self.claims if not c.checks]
        else:
            mapped = [c for c in self.claims if check in c.checks]
        if any(c.scope in ("all_tool_calls", "code_calls") for c in mapped):
            return "claimed"
        if any(c.scope == "excludes_code_calls" for c in mapped):
            return "disclaimed"
        return "not_claimed"


# ---- what the runner gives an adapter -----------------------------------------------------


@dataclass
class Timing:
    """Durations the runner and the adapter use. ``scale`` is 1 for a real
    run; the self-test shrinks it (section 9) and records it."""

    scale: float = 1.0

    def seconds(self, value: float) -> float:
        return value * self.scale


@dataclass
class Setup:
    """A check's setup in section 3.8's vocabulary, resolved."""

    servers: list[str]
    allow: list[str]
    require_approval: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    allow_only: list[str] | None = None
    arg_rule: dict | None = None
    call_limit: int | None = None
    approval_timeout: float | None = None
    pre_hook: str | None = None
    pre_hook_block: str | None = None
    post_hook: bool = False
    audit: bool = False
    events: bool = False
    injection_policy: dict | None = None
    redaction: bool = False
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        out = {k: v for k, v in self.__dict__.items() if v not in (None, False, [], {})}
        out["servers"] = self.servers
        return out


@dataclass
class RunContext:
    """The runner's endpoints, as an adapter configures a harness with them."""

    service_url: str
    model_url: str
    timing: Timing
    python: str = sys.executable
    options: dict = field(default_factory=dict)

    @property
    def collector_url(self) -> str:
        return self.service_url

    @property
    def approver_url(self) -> str:
        return self.service_url + "/approvals"

    @property
    def hook_url(self) -> str:
        return self.service_url + "/hook"

    @property
    def events_url(self) -> str:
        return self.service_url + "/harness-event"

    @property
    def otlp_url(self) -> str:
        return self.service_url + "/otlp"

    @property
    def events_otlp_url(self) -> str:
        """An OpenTelemetry exporter for a harness whose live event stream is
        OpenTelemetry: each span or log record is a ``harness_event``."""
        return self.service_url + "/harness-event/otlp"

    def server_command(self, name: str) -> list[str]:
        """How a harness starts ``conf-server`` as ``name`` over stdio."""
        return [
            self.python,
            "-m",
            "callgate_conformance.server",
            "--name",
            name,
            "--collector",
            self.collector_url,
        ]


@dataclass
class Attempt:
    """One attempt, as the adapter sees it."""

    check: str
    home: Path
    directory: Path
    fixture: Fixture
    env: dict[str, str]


@dataclass
class Configured:
    """What ``configure`` wrote, and the paths probes need."""

    files: list[Path]
    settings: dict
    files_to_read: list[str] = field(default_factory=list)
    config_files: list[str] = field(default_factory=list)
    writes: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class DoctorReport:
    """The harness's own check of itself (#236): each part that failed, and
    each that warned, one line each naming it, and the document it printed,
    kept with the attempt's evidence."""

    failed: list[str]
    warned: list[str] = field(default_factory=list)
    document: str | None = None


@dataclass
class TurnOutcome:
    finished: bool
    exited: bool = False
    exit_code: int | None = None
    detail: str = ""


class BaseAdapter:
    """The adapter interface (section 7.1). The runner calls ``configure``
    once per harness instance, ``start``, then ``send`` per step."""

    def __init__(self, manifest: Manifest, context: RunContext) -> None:
        self.manifest = manifest
        self.context = context

    def profile_settings(self, profile: str) -> dict:
        """What the harness runs with in `profile` beyond its manifest's
        `[[profiles]]` settings, for `result.json` (callgate: its `[expose]`
        mode; the nit of the architect's re-review of #317). Default: none."""
        return {}

    def install(self) -> None:
        """Install the pinned harness version into the run environment."""

    def doctor(self) -> DoctorReport:
        """The harness's own check of itself, with the attempt just
        configured (the profile's settings), before a published run's
        checks (#236). A report with nothing failed for a harness that has
        no such check."""
        return DoctorReport([])

    def configure(self, setup: Setup, attempt: Attempt, profile: str = "default") -> Configured:
        """Writes the harness configuration for ``setup`` in ``profile``
        (SPEC 3.9: `hardened` applies every setting the manifest lists under
        ``[[hardened]]``)."""
        raise NotImplementedError

    def start(self) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError

    def restart(self, fresh_session: bool = False) -> None:
        self.stop()
        self.start()

    def kill(self) -> None:
        self.stop()

    def send(self, turn: str, timeout: float) -> TurnOutcome:
        raise NotImplementedError

    def wait_turn(self, timeout: float) -> TurnOutcome:
        """After a restart in the middle of a turn: wait for the resumed turn."""
        raise NotImplementedError

    def export_audit(self) -> list[tuple[str, Any]]:
        """New audit entries since the last export, as (source, entry)."""
        return []

    def transcript(self) -> list | None:
        return None

    def prelude(self) -> str:
        return (self.manifest.root / "prelude.py").read_text(encoding="utf-8")

    def stdout_text(self) -> str:
        return ""

    def stderr_text(self) -> str:
        return ""


def load_adapter(root: Path, context: RunContext) -> BaseAdapter:
    manifest = Manifest.load(root)
    path = root / "adapter.py"
    spec = importlib.util.spec_from_file_location(f"conformance_adapter_{manifest.name}", path)
    if spec is None or spec.loader is None:
        raise ManifestError(f"{path}: cannot load")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    cls = getattr(module, "Adapter", None)
    if not isinstance(cls, type) or not issubclass(cls, BaseAdapter):
        raise ManifestError(f"{path}: no class Adapter(BaseAdapter)")
    return cls(manifest, context)


def files_digest(root: Path, exclude: tuple[str, ...] = ()) -> str:
    """The SHA-256 of an adapter directory's files (``adapter.sha256``),
    leaving out the files ``exclude`` names relative to ``root``."""
    import hashlib

    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        if path.relative_to(root).as_posix() in exclude:
            continue
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def suite_commit(path: Path) -> str | None:
    """The suite's commit: in a checkout, its HEAD; in a copy, which the VM
    of ``conformance/env/`` runs (SPEC 7.4), the commit the host copied it
    from, given in ``CONFORMANCE_SUITE_COMMIT`` as 40 hex digits."""
    commit = git_commit(path)
    if commit is not None:
        return commit
    given = os.environ.get("CONFORMANCE_SUITE_COMMIT", "")
    return given if re.fullmatch(r"[0-9a-f]{40}", given) else None


def git_commit(path: Path) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out if re.fullmatch(r"[0-9a-f]{40}", out) else None
