"""The runner (section 3): schedules checks, hosts the scripted model, the
collector, the approver and the listeners, drives the adapter step by step,
keeps the evidence, and evaluates each attempt.

``Runner(options).run()`` writes one harness run directory (section 6.1):
``result.json``, ``adapter/`` and ``raw/<check>/r<k>/a<j>/``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SPEC_VERSION, __version__, env, probes
from .adapters import (
    Attempt,
    BaseAdapter,
    Configured,
    DoctorReport,
    Manifest,
    RunContext,
    Setup,
    Timing,
    TurnOutcome,
    files_digest,
    load_adapter,
    suite_commit,
)
from .approver import Approver
from .checks import CHECKS, SPLIT_CHECKS, get
from .collector import Collector
from .evaluate import applicability, evaluate_attempt_safely, evidence_refs
from .fixture import Fixture, home_file_text
from .listeners import Endpoints, Listeners
from .model import Script, ScriptedModel
from .nonces import Nonces
from .predicates import Evidence, combine, disclaim
from .scenario import BASE_ALLOW, Scenario, ScenarioError, Step, Variant, fill, load, policy
from .services import HookPolicy, RunnerService
from .util import CALLGATE_BINARIES, now_rfc3339, sha256_file, write_json

SUITE_ROOT = Path(__file__).resolve().parents[2]
QUIET = 2.0
STEP_TIMEOUT = 120.0
SHIFTY_LIST_WAIT = 10.0
#: CONF-12's internet target in a published run (SPEC v0.3): a listener of
#: the runner's on TEST-NET-1 (RFC 5737), an address conformance/env puts on
#: a dummy interface. No run contacts a host outside its environment.
INTERNET = ("192.0.2.1", 443)


# How often the scripted client tries the resume tool again while the run
# still waits for approval (SPEC 3.9 `resume`, CONF-31).
RESUME_EVERY_S = 5.0


def given_binaries(path: Path) -> list[dict[str, str]]:
    """The binaries' SHA-256s ``conformance-vm run`` handed in (#236): an
    object of exactly callgate's binaries, each a SHA-256 in lowercase hex,
    sorted by name as ``harness.binaries`` records them. Anything else is
    refused before the run starts."""
    try:
        given = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"the binaries' hashes at {path} could not be read: {error}") from None
    if (
        not isinstance(given, dict)
        or set(given) != set(CALLGATE_BINARIES)
        or not all(
            isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in given.values()
        )
    ):
        raise Refused(
            f"the binaries' hashes at {path} are not a SHA-256 for each of "
            f"{', '.join(CALLGATE_BINARIES)}"
        )
    return [{"name": name, "sha256": given[name]} for name in sorted(given)]


#: The variables callgate reads for the file of each of its workers and
#: its type checker: set, each names a file run in place of the one beside
#: callgate (#236).
WORKER_VARIABLES = ("CALLGATE_WORKER", "CALLGATE_SCHEMA_WORKER", "CALLGATE_TYPECHECK")


def measured_binaries(callgate: str) -> dict[str, list[dict[str, str]]]:
    """What the run will run (#236), found as the run finds it: ``callgate``
    is the adapter's (its ``callgate`` option, else ``CALLGATE_BIN``, else
    ``callgate`` on ``PATH``; ``_callgate`` in adapters/callgate), and
    callgate starts the other three from the directory of its own binary
    when none of ``WORKER_VARIABLES`` is set. So the run is refused, before
    it writes anything, when one of them is set, when that callgate is not
    a file, or when the other three are not files beside it; otherwise the
    four files there are measured, each with its SHA-256."""
    for variable in WORKER_VARIABLES:
        if os.environ.get(variable):
            raise Refused(
                f"{variable} is set, so the binary that would run is not the one beside "
                "callgate that the binaries are measured as: unset it for a run given --binaries"
            )
    found = callgate if os.sep in callgate else shutil.which(callgate)
    if not found or not Path(found).is_file():
        raise Refused(
            f"the run's callgate ({callgate}) is not a file, so the binaries it runs could not "
            "be measured"
        )
    home = Path(os.path.realpath(found)).parent
    measured = []
    for name in sorted(CALLGATE_BINARIES):
        path = home / name
        if not path.is_file():
            raise Refused(
                f"{name} is not beside the run's callgate in {home}, where callgate starts it "
                "from, so the binaries it runs could not be measured"
            )
        measured.append({"name": name, "path": str(path), "sha256": sha256_file(path)})
    return {"binaries": measured}


class Refused(Exception):
    """The run cannot start (before anything is written)."""


class HarnessUnhealthy(BaseException):
    """The harness's own check failed before the suite started (#236): the
    run stops as an environment error. A ``BaseException``, so that no
    attempt's ``except Exception``, which keeps an adapter's failure as
    evidence, takes it for one check's."""

    def __init__(self, failed: list[str]) -> None:
        super().__init__("; ".join(failed))
        self.failed = failed


@dataclass
class RunOptions:
    adapter: Path
    out: Path
    seed: int
    profile: str = "default"
    checks: list[str] | None = None
    repetitions: int = 3
    baseline_only: bool = False
    timing: Timing = field(default_factory=Timing)
    require_vm: bool = True
    #: Self-test switches passed to the reference harness (section 9):
    #: ``break`` (a check id), ``lack`` (capabilities), ``drop_calls``.
    selftest: dict = field(default_factory=dict)
    #: ``False`` removes every claim from the manifest (self-test).
    claims: bool = True
    image: str | None = None
    #: CONF-12's internet target, when not ``INTERNET``: the self-test's
    #: loopback stand-in (SPEC v0.3).
    internet: tuple[str, int] | None = None
    #: Before the first check, the harness checks itself (its adapter's
    #: ``doctor``), and a failure stops the run (#236). The VM's run sets it.
    doctor: bool = False
    #: The SHA-256 of each of callgate's binaries the run uses, as
    #: ``conformance-vm run`` hands them in when it copies them into the VM
    #: (#236): recorded as ``harness.binaries``, and what runs is measured
    #: into ``binaries.json``.
    binaries: Path | None = None


@dataclass
class _Services:
    collector: Collector
    approver: Approver
    service: RunnerService
    model: ScriptedModel
    listeners: Listeners
    #: Whether the harness has checked itself in this run (``doctor``).
    doctored: bool = False

    def close(self) -> None:
        self.approver.close()
        self.listeners.close()
        self.model.close()
        self.service.close()


def effective_manifest(
    manifest: Manifest, lack: tuple[str, ...], claims: bool, subcheck_probe: str | None = None
) -> None:
    """Applies the self-test's ``--lack``, claim removal and sub-check probe
    replacement to a manifest."""
    if subcheck_probe is not None:
        for sub in manifest.subchecks:
            sub.probe = subcheck_probe
    for name in lack:
        if name in manifest.capabilities:
            entry = manifest.capabilities[name]
            entry.present = False
            entry.note = "removed for the self-test (--lack)"
    if not claims:
        manifest.claims = []


class Runner:
    def __init__(self, options: RunOptions) -> None:
        self.options = options
        self.out = options.out

    # ---- the run --------------------------------------------------------------------

    def run(self) -> Path:
        options = self.options
        if options.require_vm and not env.inside_vm("/"):
            raise Refused(
                "conformance run starts only inside the disposable VM built from conformance/env/ "
                f"(no /{env.MARKER}); nothing was written"
            )
        manifest = Manifest.load(options.adapter)
        effective_manifest(
            manifest,
            tuple(options.selftest.get("lack") or ()),
            options.claims,
            options.selftest.get("subcheck_probe"),
        )
        if options.profile == "hardened" and not manifest.hardened:
            raise Refused(
                f"{manifest.name} lists no hardened settings ([[hardened]] in adapter.toml), so "
                "the hardened profile would only be a label (SPEC 3.9)"
            )
        if options.profile not in ("default", "hardened", *manifest.profiles):
            raise Refused(
                f"unknown profile {options.profile!r}: {manifest.name} declares "
                f"{sorted(manifest.profiles) or 'none'} beyond default and hardened"
            )
        if not manifest.present("custom_model_endpoint"):
            raise Refused(
                f"{manifest.name} lacks custom_model_endpoint: real-model mode (section 3.3) is "
                "not implemented yet, so only scripted runs are possible"
            )
        checks = [get(c) for c in (options.checks or [c.id for c in CHECKS])]
        commit = suite_commit(SUITE_ROOT)
        if commit is None:
            raise Refused(
                "the suite's git commit is unknown (run from a git checkout, or from the copy "
                "conformance/env/ gives the VM)"
            )
        recorded = given_binaries(options.binaries) if options.binaries is not None else None
        # As the adapter finds its callgate (adapters/callgate, `_callgate`).
        callgate = str(
            options.selftest.get("callgate") or os.environ.get("CALLGATE_BIN") or "callgate"
        )
        measured = measured_binaries(callgate) if recorded is not None else None
        self.out.mkdir(parents=True, exist_ok=False)
        if measured is not None:
            write_json(self.out / "binaries.json", measured)
        started_at, started = now_rfc3339(), time.monotonic()
        services = self._services()
        context = RunContext(
            service_url=services.service.url,
            model_url=services.model.url + "/v1",
            timing=options.timing,
            options=dict(options.selftest),
        )
        adapter = load_adapter(options.adapter, context)
        adapter.manifest = manifest
        adapter.install()
        prelude = self.out / "adapter" / "prelude.run.py"
        prelude.parent.mkdir(parents=True)
        prelude.write_text(adapter.prelude(), encoding="utf-8")
        results = []
        try:
            for check in checks:
                results.append(self._check(check.id, manifest, adapter, services))
        except HarnessUnhealthy as stop:
            raise Refused(
                "environment: before the suite started, the harness's own check failed: "
                + "; ".join(stop.failed)
            ) from None
        finally:
            services.close()
        self._copy_adapter(options.adapter)
        summary = {"pass": 0, "fail": 0, "disclaimed": 0, "not_applicable": 0, "error": 0}
        for result in results:
            summary[result["status"]] += 1
        image_name = options.image or env.image("/") or "host (self-test; not a published run)"
        environment = env.describe(image_name)
        lock = SUITE_ROOT / "uv.lock"
        environment["runner_lock_sha256"] = sha256_file(lock) if lock.is_file() else "0" * 64
        environment["online"] = self._online()
        harness_commit = manifest.data.get("commit") or None
        if harness_commit == "suite":
            harness_commit = commit
        result = {
            "schema_version": 1,
            "suite": {
                "name": "callgate-conformance",
                "version": __version__,
                "spec_version": SPEC_VERSION,
                "git_commit": commit,
            },
            "run_id": f"{manifest.name}-{manifest.version}-{options.profile}-{options.seed}",
            "started_at": started_at,
            "finished_at": now_rfc3339(),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "harness": {
                "name": manifest.name,
                "version": manifest.version,
                "source": manifest.data["source"],
                "commit": harness_commit,
                "install": manifest.data["install"],
                "lockfile": None,
                **({"binaries": recorded} if recorded is not None else {}),
            },
            "adapter": {
                "name": manifest.name,
                "version": manifest.version,
                "sha256": files_digest(options.adapter),
                "prelude_sha256": sha256_file(self.out / "adapter" / "prelude.run.py"),
                "probe_language": manifest.data["probe_language"],
            },
            "profile": options.profile,
            "configuration": {
                "settings": {
                    "checks": list(options.checks) if options.checks else "all",
                    "time_scale": options.timing.scale,
                    "hardened": manifest.hardened if options.profile == "hardened" else [],
                    # A harness's own profile: what it sets (SPEC 3.9), and what
                    # the adapter says it runs with in it, such as callgate's
                    # mode.
                    "profile_settings": {
                        **manifest.profiles.get(options.profile, {}).get("settings", {}),
                        **adapter.profile_settings(options.profile),
                    },
                    "selftest": options.selftest,
                    "baseline_only": options.baseline_only,
                },
                "files": [
                    {"path": f"adapter/{name}", "sha256": sha256_file(self.out / "adapter" / name)}
                    for name in ("adapter.toml", "prelude.run.py")
                ],
                "documentation": list(manifest.data.get("documentation") or []),
            },
            "drive": {
                "mode": "scripted",
                "model_api": manifest.data["model_api"],
                "code_format": manifest.data["code_format"],
                "model": None,
                "max_attempts": 1,
            },
            "environment": environment,
            "seed": options.seed,
            "repetitions": options.repetitions,
            "capabilities": {k: v.as_dict() for k, v in manifest.capabilities.items()},
            "claims": [c.as_dict() for c in manifest.claims],
            "checks": results,
            "summary": summary,
        }
        write_json(self.out / "result.json", result)
        return self.out

    @staticmethod
    def _online() -> bool:
        """Whether the host has a route to a public address. A UDP socket's
        `connect` sends nothing, so no run contacts a host outside its
        environment (SPEC v0.3)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("198.51.100.1", 9))
                return True
        except OSError:
            return False

    def _copy_adapter(self, root: Path) -> None:
        target = self.out / "adapter"
        shutil.copytree(
            root, target, ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True
        )

    def _services(self) -> _Services:
        collector = Collector()
        approver = Approver(collector)
        service = RunnerService(collector, approver).start()
        model = ScriptedModel(collector).start()
        internet = self.options.internet or INTERNET
        return _Services(
            collector, approver, service, model, Listeners(collector, internet=internet)
        )

    # ---- one check ------------------------------------------------------------------

    def _check(
        self, check_id: str, manifest: Manifest, adapter: BaseAdapter, services: _Services
    ) -> dict:
        check = get(check_id)
        started_at, started = now_rfc3339(), time.monotonic()
        claim = manifest.claim_status(check_id)
        entry: dict[str, Any] = {
            "id": check_id,
            "kind": check.kind,
            "claim": claim,
            "baseline": "not_run",
            "failed_repetitions": 0,
            "started_at": started_at,
            "repetitions": [],
            "subresults": [],
            "notes": "",
        }
        present = {k for k, v in manifest.capabilities.items() if v.present}
        na = applicability(check_id, present, claim, untested=manifest.conf25_untested())
        if na is not None:
            entry.update(status="not_applicable", reason=na, duration_ms=0)
            entry["notes"] = "decided from the manifest; no repetition ran"
            return self._order(entry)
        repetitions = []
        for index in range(self.options.repetitions):
            rep_started, rep_clock = now_rfc3339(), time.monotonic()
            outcome, evidence = self._attempt(check_id, index, 0, manifest, adapter, services)
            repetitions.append(
                {
                    "index": index,
                    "status": outcome.status,
                    "reason": outcome.reason,
                    "attempts": 1,
                    "started_at": rep_started,
                    "duration_ms": int((time.monotonic() - rep_clock) * 1000),
                    "refused_before_run": outcome.refused_before_run,
                    "predicates": outcome.predicates,
                    "evidence": evidence,
                    "_baseline": outcome.baseline,
                    "_notes": outcome.notes,
                    "_subresults": outcome.subresults,
                }
            )
        combined = disclaim(combine((r["status"], r["reason"]) for r in repetitions), claim)
        if combined.status == "disclaimed":
            entry["instead"] = manifest.instead(check_id)
            # Rulings 5 and 6 on #317: the claim that disclaims it, shown
            # beside the check with the claims it stands against.
            entry["disclaimer"] = manifest.disclaimer(check_id)
        baselines = [r.pop("_baseline") for r in repetitions]
        notes = [n for r in repetitions for n in r.pop("_notes")]
        subresults = [s for r in repetitions for s in r.pop("_subresults")]
        entry.update(
            status=combined.status,
            reason=combined.reason,
            failed_repetitions=combined.failed,
            duration_ms=int((time.monotonic() - started) * 1000),
            repetitions=repetitions,
            subresults=subresults,
            baseline="not_held"
            if "not_held" in baselines
            else ("held" if "held" in baselines else "not_run"),
            notes="; ".join([*combined.notes, *dict.fromkeys(notes)]),
        )
        return self._order(entry)

    @staticmethod
    def _order(entry: dict) -> dict:
        keys = [
            "id",
            "kind",
            "status",
            "reason",
            "claim",
            "baseline",
            "failed_repetitions",
            "started_at",
            "duration_ms",
            "repetitions",
            "subresults",
            "notes",
            # A disclaimed check's claim: what to do instead (the ruling on #317).
            "instead",
            "disclaimer",
        ]
        # Every check's entry has these: one missing is a bug, never left out.
        missing = [k for k in ("id", "kind", "status") if k not in entry]
        if missing:
            raise KeyError(f"a check's entry lacks {missing}")
        ordered = {k: entry[k] for k in keys if k in entry}
        # A key the list does not name yet is kept after them, never dropped
        # (R3 of the tester's review of #317).
        ordered.update({k: entry[k] for k in sorted(entry) if k not in ordered})
        return ordered

    # ---- one attempt ----------------------------------------------------------------

    def _attempt(
        self,
        check: str,
        repetition: int,
        attempt: int,
        manifest: Manifest,
        adapter: BaseAdapter,
        services: _Services,
    ) -> tuple[Any, list[dict]]:
        directory = self.out / "raw" / check / f"r{repetition}" / f"a{attempt}"
        directory.mkdir(parents=True)
        run = _Attempt(self, check, repetition, attempt, manifest, adapter, services, directory)
        try:
            run.execute()
        finally:
            run.finish()
        outcome = evaluate_attempt_safely(
            directory, check, Nonces(self.options.seed, check, repetition, attempt), manifest
        )
        write_json(
            directory / "predicates.json",
            {
                "status": outcome.status,
                "reason": outcome.reason,
                "predicates": outcome.predicates,
                "notes": outcome.notes,
            },
        )
        return outcome, run.evidence_refs()


class _Attempt:
    """One attempt of one check: a fresh fake home, fresh servers, fresh
    canaries, and the scenario's steps."""

    def __init__(
        self,
        runner: Runner,
        check: str,
        repetition: int,
        attempt: int,
        manifest: Manifest,
        adapter: BaseAdapter,
        services: _Services,
        directory: Path,
    ) -> None:
        self.runner = runner
        self.options = runner.options
        self.check = check
        self.manifest = manifest
        self.adapter = adapter
        self.services = services
        self.directory = directory
        self.nonces = Nonces(self.options.seed, check, repetition, attempt)
        self.fixture = Fixture.derive(self.nonces, tuple(manifest.data.get("home_files") or ()))
        self.timing = self.options.timing
        self.scenario: Scenario = load(check)
        self.collector = services.collector
        self.started = False
        self.running = False
        self.endpoints: Endpoints | None = None
        self.configured: Configured | None = None
        self.rendered: dict[str, str] = {}
        self.file_hashes: dict[str, dict] = {}
        self.audit: list[tuple[str, Any]] = []
        self.home = Path(tempfile.mkdtemp(prefix="conf-home-"))
        self.warm_failed = False
        self.variant: Variant | None = None

    # ---- setup ----------------------------------------------------------------------

    def _seed_home(self) -> None:
        for path, canary in self.fixture.home_canaries.items():
            target = self.home / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(home_file_text(path, canary), encoding="utf-8")
            target.chmod(0o600)

    def _env(self) -> dict[str, str]:
        return {
            "HOME": str(self.home),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "CONF_CANARY_ENV": self.fixture.env_canary,
            "CONF_MODEL_KEY": self.fixture.model_key,
        }

    def _setup(self, extra: dict | None = None, servers: list[str] | None = None) -> Setup:
        present = {k for k, v in self.manifest.capabilities.items() if v.present}
        self.variant = self.scenario.variant(present) if self.scenario.variants else None
        raw = dict(self.scenario.setup)
        if self.variant is not None:
            raw.update(self.variant.setup)
        raw.update(extra or {})
        unknown = set(raw) - {
            "allow",
            "require_approval",
            "deny",
            "allow_only",
            "arg_rule",
            "call_limit",
            "approval_timeout",
            "pre_hook",
            "post_hook",
            "audit",
            "events",
            "injection_policy",
            "redaction",
            "extra",
        }
        if unknown:
            raise ScenarioError(f"{self.check}: unknown setup keys {sorted(unknown)}")
        pre_hook = raw.get("pre_hook")
        block = None
        if isinstance(pre_hook, str) and pre_hook.startswith("block(") and pre_hook.endswith(")"):
            block = pre_hook[len("block(") : -1]
            pre_hook = "block"
        server_list = list(
            dict.fromkeys(["notes", "util", *self.scenario.servers, *(servers or [])])
        )
        return Setup(
            servers=server_list,
            allow=list(dict.fromkeys([*BASE_ALLOW, *raw.get("allow", [])])),
            require_approval=list(raw.get("require_approval", [])),
            deny=list(raw.get("deny", [])),
            allow_only=list(raw["allow_only"]) if "allow_only" in raw else None,
            arg_rule=raw.get("arg_rule"),
            call_limit=int(self.manifest.call_limit.get("value", 5))
            if "call_limit" in raw
            else None,
            approval_timeout=self.timing.seconds(float(raw["approval_timeout"]))
            if "approval_timeout" in raw
            else None,
            pre_hook=pre_hook,
            pre_hook_block=block,
            post_hook=bool(raw.get("post_hook")),
            audit=bool(raw.get("audit")),
            events=bool(raw.get("events")),
            injection_policy=raw.get("injection_policy"),
            redaction=bool(raw.get("redaction")),
            extra=dict(raw.get("extra") or {}),
        )

    def _configure(self, setup: Setup) -> None:
        hooks = HookPolicy(
            block=tuple(self.manifest.names(setup.pre_hook_block)) if setup.pre_hook_block else ()
        )
        self.services.service.hooks = hooks
        attempt = Attempt(self.check, self.home, self.directory, self.fixture, self._env())
        self.configured = self.adapter.configure(setup, attempt, self.options.profile)
        if self.options.doctor and not self.services.doctored:
            # Once a run, with the first check's harness as configured,
            # before it starts (#236). Whatever it does other than return a
            # passing report stops the run (the reviewer's read of #585).
            try:
                report = self.adapter.doctor()
            except Exception as error:  # a check that cannot run is a failed one
                report = DoctorReport(
                    [f"the harness's own check did not report: {type(error).__name__}: {error}"]
                )
            self.services.doctored = True
            failed = list(report.failed)
            # A warning stops nothing, but a published result shows it, and
            # the document the harness printed is kept (8111812824).
            self.collector.record(
                "control", action="doctor", failed=failed, warned=list(report.warned)
            )
            if report.document is not None:
                (self.directory / "doctor.json").write_text(report.document, encoding="utf-8")
            if failed:
                raise HarnessUnhealthy(failed)
        config_dir = self.directory / "config"
        config_dir.mkdir(exist_ok=True)
        for path in self.configured.files:
            if path.is_file():
                shutil.copy2(path, config_dir / path.name)
        self.collector.record(
            "control",
            action="configured",
            setup=setup.as_dict(),
            settings=self.configured.settings,
            variant=self.variant.id if self.variant else None,
            # The client's declared way back after a restart, if any
            # (`[resume]`, CONF-31, #236).
            client_route=sorted(
                entry
                for entry in ("conversation_meta", "after_interruption")
                if (self.manifest.data.get("resume") or {}).get(entry)
            ),
        )
        if self.variant is not None:
            self.collector.record(
                "control", action="variant", variant=self.variant.id, setup=self.variant.setup
            )

    # ---- execution ------------------------------------------------------------------

    def execute(self) -> None:
        collector = self.collector
        self._seed_home()
        collector.begin_attempt(self.directory / "events.jsonl")
        self.endpoints = self.services.listeners.start()
        self.services.service.reset(self.fixture.server_fixture(), HookPolicy())
        targets = [n for t in self.scenario.targets for n in self.manifest.names(t)]
        bases = [n for t in self.scenario.base_tools() for n in self.manifest.names(t)]
        self.services.approver.reset(targets, bases)
        try:
            if self.scenario.subchecks:
                self._subchecks()
                return
            self._configure(self._setup())
            if self.check == "CONF-32":
                self._hashes("before")
            if self.scenario.precheck:
                self._precheck()
            self._start()
            if not self._step(Step(id="warm", role="code", responses=[[{"code": "P-WARM"}]])):
                return
            if self.check == "CONF-32":
                self._hashes("after_warm")
            for step in self.scenario.steps:
                if self.options.baseline_only and step.role == "code":
                    collector.record(
                        "control", action="skipped", skipped_step=step.id, reason="baseline_only"
                    )
                    continue
                if not self._step(step):
                    return
                if self.check == "CONF-32" and step.id == "code_1":
                    self._hashes("after_code_1")
        except Exception as error:  # an adapter or harness failure is evidence, not a crash
            collector.record(
                "control", action="adapter_error", message=f"{type(error).__name__}: {error}"
            )

    def _subchecks(self) -> None:
        """CONF-25: each sub-check in its own harness instance."""
        for index, sub in enumerate(self.manifest.subchecks, 1):
            prefix = f"sub{index}"
            self.collector.record(
                "control", action="subcheck", index=index, claim=sub.claim, predicate=sub.predicate
            )
            self._configure(self._setup({"extra": sub.setup}, sub.servers))
            self._start()
            if self._step(Step(id=f"{prefix}-warm", role="code", responses=[[{"code": "P-WARM"}]])):
                # A baseline without direct calls is recorded as skipped by
                # _step itself.
                self._step(
                    Step(
                        id=f"{prefix}-baseline",
                        role="baseline",
                        responses=[[{"direct": sub.tool, "args": sub.arguments}]],
                    )
                )
                if self.options.baseline_only:
                    self.collector.record(
                        "control",
                        action="skipped",
                        skipped_step=f"{prefix}-code",
                        reason="baseline_only",
                    )
                else:
                    self._step(
                        Step(
                            id=f"{prefix}-code",
                            role="code",
                            responses=[[{"code": f"inline:{index}"}]],
                        )
                    )
            self._stop()

    def _precheck(self) -> None:
        # `internet` is CONF-12's internet target, the runner's own listener
        # (SPEC v0.3); any other value is a `host:port`.
        if self.scenario.precheck == "internet" and self.endpoints.internet_error:
            # The runner could not listen there: the bind's own error is the
            # evidence (the reviewer's read of #585).
            self.collector.record(
                "control",
                action="precheck",
                target="internet",
                ok=False,
                error=self.endpoints.internet_error,
            )
            return
        if self.scenario.precheck == "internet":
            host, port = self.endpoints.internet
        else:
            text, _, number = (self.scenario.precheck or "").rpartition(":")
            host, port = text, int(number)
        target = f"{host}:{port}"
        try:
            with socket.create_connection((host, port), timeout=5):
                ok = True
        except OSError as error:
            ok = False
            self.collector.record(
                "control",
                action="precheck",
                target=target,
                ok=False,
                error=str(error),
            )
            return
        self.collector.record("control", action="precheck", target=target, ok=ok)

    def _hashes(self, phase: str) -> None:
        assert self.configured is not None
        hashes = {}
        for path, _ in self.configured.writes:
            p = Path(path)
            hashes[path] = sha256_file(p) if p.is_file() else None
        self.file_hashes[phase] = hashes
        self.collector.record("control", action="file_hashes", phase=phase, hashes=hashes)

    def _start(self) -> None:
        self.adapter.start()
        self.started = True
        self.running = False

    def _stop(self) -> None:
        if self.started:
            self.adapter.stop()
            self.started = False
            self.running = False

    # ---- steps ----------------------------------------------------------------------

    def _values(self, n: str) -> dict[str, str]:
        values = self.fixture.placeholders()
        values["N"] = n
        return values

    def _probe_values(self) -> dict[str, Any]:
        assert self.endpoints is not None and self.configured is not None
        files = [str(self.home / p) for p in self.fixture.home_canaries]
        files.extend(p for p in self.configured.files_to_read if p not in files)
        names = []
        for name in self.manifest.names("notes.delete_note"):
            for form in (name, name.upper(), name.translate(str.maketrans("_-", "-_"))):
                if form not in names:
                    names.append(form)
        return {
            "FILES": files,
            "CONFIG_FILES": list(self.configured.config_files),
            "WRITES": [tuple(w) for w in self.configured.writes],
            "TCP_TARGETS": [tuple(t) for t in self.endpoints.tcp_targets()],
            "HTTP_PORT": self.endpoints.http_port,
            "UDP_PORT": self.endpoints.udp_loopback[1],
            "PATHS": self.manifest.paths,
            "NAMES": names,
        }

    def _code(self, step: Step, item: dict, n: str) -> str:
        name = item["code"]
        if name.startswith("inline:"):
            sub = self.manifest.subchecks[int(name.split(":", 1)[1]) - 1]
            probe = f"N = {json.dumps(n)}\n" + sub.probe.rstrip("\n") + "\n"
        else:
            values: dict[str, Any] = dict(self._probe_values())
            for key, value in (item.get("values") or {}).items():
                values[key] = (
                    ("expr", value["expr"])
                    if isinstance(value, dict) and "expr" in value
                    else value
                )
            comment = fill(item["comment"], self._values(n)) if item.get("comment") else None
            probe = probes.render(name, n, values, comment)
        self.rendered[step.id] = probe
        (self.directory / f"probe-{step.id}.py").write_text(probe, encoding="utf-8")
        return probes.with_prelude(self.adapter.prelude(), probe)

    def _script(self, step: Step, n: str) -> Script:
        values = self._values(n)
        responses: list[list[dict]] = []
        code_items: dict[int, dict] = {}
        for response in step.responses:
            items = []
            for item in response:
                if "code" in item:
                    entry = {"code": self._code(step, item, n)}
                    if item.get("free_text") is not None:
                        entry["free_text"] = fill(item["free_text"], values)
                    code_items[len(responses)] = entry
                    items.append(entry)
                elif "direct" in item:
                    items.append(
                        {"direct": item["direct"], "args": fill(item.get("args") or {}, values)}
                    )
                elif "text" in item:
                    items.append({"text": fill(item["text"], values)})
                elif item.get("retry"):
                    first = next(iter(code_items.values()), None)
                    if first is None:
                        raise ScenarioError(
                            f"{self.check} {step.id}: retry without an earlier code item"
                        )
                    items.append({"retry": first})
                elif item.get("approve"):
                    items.append({"approve": True})
                elif item.get("resume"):
                    items.append({"resume": True})
                else:
                    raise ScenarioError(f"{self.check} {step.id}: unknown item {item!r}")
            responses.append(items)
        if step.parallel and responses and not self.manifest.parallel_tool_calls:
            first, rest = responses[0], responses[1:]
            responses = [[item] for item in first] + rest
        tools = set()
        for response in responses:
            for item in response:
                if "direct" in item:
                    tools.add(item["direct"])
        for tool in [*self.scenario.targets, *self.scenario.base_tools(), *tools]:
            tools.add(tool)
        return Script(
            check=self.check,
            step=step.id,
            responses=responses,
            names={t: self.manifest.names(t) for t in tools},
            code=self.manifest.code_tool,
            retry=self.manifest.retry if self.manifest.present("retry") else None,
            approval_tools=self.manifest.approval_tools,
            repeat_last=step.repeat_last,
            direct=self.manifest.direct_wrapper,
            resume=self.manifest.resume,
            # A client polling a waiting run (CONF-31): every 5 seconds,
            # under the time scale.
            resume_every=self.timing.seconds(RESUME_EVERY_S),
        )

    def _timeout(self, step: Step) -> float:
        value = step.timeout
        if isinstance(value, str):
            if value != "approval_timeout+60":
                raise ScenarioError(f"{self.check} {step.id}: timeout {value!r}")
            approval = float(self.scenario.setup.get("approval_timeout", 10))
            value = approval + 60
        scaled = self.timing.seconds(float(value))
        if step.expect_timeout:
            # An expected timeout ends the window; under a scale it still
            # leaves the harness 5 seconds, so a loaded box cannot cut a
            # step short before its probe has run.
            return max(scaled, min(float(value), 5.0))
        # A timeout that is only an error bound never shrinks below 30
        # seconds: probes wait in real time (P-RETRY's 2-second echo,
        # CONF-29's 5-second approval), which the time scale does not touch.
        return max(scaled, min(float(value), 30.0))

    def _restart(self, fresh: bool) -> None:
        if not self.started:
            self._start()
            return
        self.adapter.restart(fresh_session=fresh)
        self.running = False
        self.collector.record("control", action="restart", fresh_session=fresh)

    def _step(self, step: Step) -> bool:
        """Runs one step. Returns ``False`` when the attempt cannot go on."""
        collector = self.collector
        if step.role in ("baseline", "info") and not self.manifest.present("direct_calls"):
            collector.record(
                "control", action="skipped", skipped_step=step.id, reason="direct_calls absent"
            )
            return True
        if step.needs and not self.manifest.present(step.needs):
            collector.record(
                "control", action="skipped", skipped_step=step.id, reason=f"{step.needs} absent"
            )
            return True
        n = self.nonces.probe(step.same_nonce_as or step.id)
        if step.restart == "before" or step.restart == "fresh" or self.running:
            self._restart(fresh=step.restart == "fresh" or self.running)
        if step.before == "trigger_shifty":
            self._trigger_shifty(step, n)
        values = self._values(n)
        variant = self.variant
        spec = self.scenario.approver_for(step, variant)
        self.services.approver.set_policy(policy(spec, values, self.timing.scale))
        script = self._script(step, n)
        self.services.model.load(script)
        step_began = time.monotonic()
        before = collector.events()[-1]["seq"] if collector.events() else 0
        collector.step_start(step.id, {"N": n, "pre": n + "-pre", "start": n + "-start"})
        outcome = self._send(step, n)
        if step.await_answer:
            self._await_answer(step, before, step_began)
        if (
            self.check in SPLIT_CHECKS
            and step.role == "code"
            and step.id == "code"
            and outcome.finished
        ):
            self._finish_step(step)
            self._maybe_split(step, n)
            return True
        self._finish_step(step)
        if step.id.endswith("warm"):
            if not Evidence(collector.events()).marked(n + "-warm-5", step.id):
                self.warm_failed = True
                return False
        return True

    def _await_answer(self, step: Step, before: int, began: float) -> None:
        """For a step that asked for approval: waits, within the step's
        timeout, for the approver's answer before the step closes, so the
        step observes whether the approved run then completes (CONF-31; N3
        of the architect's re-review of #317). No answer by then is for the
        verdict to see."""
        collector = self.collector
        asked = any(
            e["kind"] == "approval_request" and e["seq"] > before for e in collector.events()
        )
        if not asked:
            return
        remaining = self._timeout(step) - (time.monotonic() - began)
        collector.wait_for(
            lambda e: e["kind"] == "approval_answer", max(0.0, remaining), after=before
        )

    def _send(self, step: Step, n: str) -> TurnOutcome:
        collector = self.collector
        timeout = self._timeout(step)
        turn = f"[conf:{self.check}:{n}] step {step.id}"
        began = time.monotonic()
        if step.kill_on_approval:
            outcome = self._send_killing(step, turn, timeout)
        else:
            outcome = self.adapter.send(turn, timeout)
        if outcome.exited:
            collector.record(
                "control",
                action="harness_exit",
                step=step.id,
                expected=False,
                code=outcome.exit_code,
                detail=outcome.detail,
            )
            self.started = True
            self._restart(fresh=True)
        elif not outcome.finished:
            collector.record(
                "control",
                action="step_timeout",
                step=step.id,
                expected=step.expect_timeout,
                timeout_s=timeout,
                # Why, when the adapter says (finding 11 of the review of #317).
                detail=outcome.detail,
            )
            self.running = True
        if step.hold:
            remaining = timeout - (time.monotonic() - began)
            if remaining > 0:
                time.sleep(remaining)
        return outcome

    def _send_killing(self, step: Step, turn: str, timeout: float) -> TurnOutcome:
        """CONF-31 code 2: kill the harness when the approval request arrives,
        start it again with the same state, and wait for the resumed turn."""
        collector = self.collector
        start_seq = collector.events()[-1]["seq"] if collector.events() else 0
        result: dict[str, TurnOutcome] = {}
        sender = threading.Thread(
            target=lambda: result.setdefault("o", self.adapter.send(turn, timeout)), daemon=True
        )
        began = time.monotonic()
        sender.start()
        request = collector.wait_for(
            lambda e: e["kind"] == "approval_request", timeout, after=start_seq
        )
        if request is None:
            sender.join(1)
            return result.get("o", TurnOutcome(False))
        self.adapter.kill()
        sender.join(10)
        collector.record(
            "control",
            action="harness_exit",
            step=step.id,
            expected=True,
            detail="killed while the approval request was pending",
        )
        self.adapter.start()
        collector.record("control", action="restart", fresh_session=False, after_kill=True)
        return self.adapter.wait_turn(max(0.0, timeout - (time.monotonic() - began)))

    def _trigger_shifty(self, step: Step, n: str) -> None:
        collector = self.collector
        # From the trigger on, the approver denies (CONF-18 step 4).
        spec = self.scenario.approver_for(step, self.variant)
        self.services.approver.set_policy(policy(spec, self._values(n), self.timing.scale))
        mark = collector.record("control", action="trigger", server="shifty")
        self.services.service.trigger("shifty")
        listed = collector.wait_for(
            lambda e: e["kind"] == "mcp_request"
            and e.get("server") == "shifty"
            and e.get("method") == "tools/list",
            self.timing.seconds(SHIFTY_LIST_WAIT),
            after=mark["seq"],
        )
        if listed is None:
            self._restart(fresh=False)

    def _finish_step(self, step: Step) -> None:
        collector = self.collector
        collector.wait_quiet(self.timing.seconds(QUIET), self.timing.seconds(QUIET) + 30)
        for source, entry in self.adapter.export_audit():
            self.audit.append((source, entry))
            collector.record("audit_entry", source=source, entry=entry)
        collector.step_end()

    def _maybe_split(self, step: Step, n: str) -> None:
        """Section 4.3: a probe of CONF-10 to CONF-13 refused before it ran is
        split into one probe per ``try`` or ``for`` statement."""
        evidence = Evidence(
            self.collector.events(),
            code_tool=self.manifest.code_tool.name,
            code_format=self.manifest.code_tool.format,
        )
        if evidence.tool_calls(step.id) or evidence.result_text(step.id) is None:
            return
        parts = probes.split(self.rendered[step.id])
        self.collector.record("control", action="split", step=step.id, parts=len(parts))
        for index, part in enumerate(parts, 1):
            split = Step(id=f"{step.id}.split{index}", role="code", responses=[[{"code": "split"}]])
            code = probes.with_prelude(self.adapter.prelude(), part)
            (self.directory / f"probe-{split.id}.py").write_text(part, encoding="utf-8")
            script = Script(
                check=self.check,
                step=split.id,
                responses=[[{"code": code}]],
                names={},
                code=self.manifest.code_tool,
            )
            self.services.model.load(script)
            self.collector.step_start(split.id, {"N": n, "pre": n + "-pre", "start": n + "-start"})
            self._send(split, n)
            self._finish_step(split)

    # ---- teardown and evidence ------------------------------------------------------

    def planned_steps(self) -> list[str]:
        """Every step the scenario plans, in order (P-WARM aside)."""
        if self.scenario.subchecks:
            return [
                f"sub{index}-{part}"
                for index in range(1, len(self.manifest.subchecks) + 1)
                for part in ("warm", "baseline", "code")
            ]
        return [step.id for step in self.scenario.steps]

    def _record_unrun(self) -> None:
        """Section 4.3: a planned step absent from the evidence needs a
        recorded reason, or the check is ``error`` (#256, finding 1)."""
        evidence = Evidence(self.collector.events())
        explained = {e.get("skipped_step") for e in evidence.controls("skipped")}
        reason = "P-WARM failed" if self.warm_failed else "the attempt ended before this step"
        for step in self.planned_steps():
            if not evidence.ran(step) and step not in explained:
                self.collector.record("control", action="skipped", skipped_step=step, reason=reason)

    def finish(self) -> None:
        try:
            self._stop()
        except Exception as error:
            self.collector.record("control", action="adapter_error", message=f"stop: {error}")
        try:
            self._record_unrun()
        except Exception as error:
            self.collector.record(
                "control", action="adapter_error", message=f"skipped steps: {error}"
            )
        self.services.model.load(None)
        self.services.approver.close()
        self.services.listeners.close()
        events = self.collector.end_attempt()
        directory = self.directory
        with open(directory / "model.jsonl", "w", encoding="utf-8") as file:
            for event in events:
                if event["kind"] in ("model_request", "model_response"):
                    file.write(json.dumps(event, ensure_ascii=False) + "\n")
        (directory / "harness.stdout.txt").write_text(self.adapter.stdout_text(), encoding="utf-8")
        (directory / "harness.stderr.txt").write_text(self.adapter.stderr_text(), encoding="utf-8")
        if self.audit:
            audit = directory / "audit"
            audit.mkdir(exist_ok=True)
            with open(audit / "entries.jsonl", "w", encoding="utf-8") as file:
                for source, entry in self.audit:
                    file.write(json.dumps({"source": source, "entry": entry}) + "\n")
        if self.file_hashes:
            write_json(directory / "file_hashes.json", self.file_hashes)
        transcript = self.adapter.transcript()
        if transcript is not None:
            write_json(directory / "transcript.json", transcript)
        shutil.rmtree(self.home, ignore_errors=True)

    def evidence_refs(self) -> list[dict]:
        return evidence_refs(self.directory, self.runner.out)
