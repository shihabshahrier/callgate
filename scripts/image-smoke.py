#!/usr/bin/env python3
"""ops_004: the smoke test of callgate's container image (#692, criteria 1, 2, 4, 5 and 7).

Usage: image-smoke.py --image REF --binaries DIR --mock FILE

  --image     the image to test, already loaded (`docker load`); never pulled
  --binaries  the directory with the platform archive's four binaries, which
              the image's must equal by SHA-256
  --mock      the test kit's mock-mcp-server, built static (musl)

Every container runs as docs/reference/docker.md recommends: a read-only root,
no capability, no-new-privileges, a tmpfs at /tmp and docker's own default
seccomp profile. The mock server runs in a second container of the same image,
on a network with no route out. No secret but throwaway values made here.

One line per row, `ok` or `FAIL`; exit status 1 when a row failed. The
containers, the volumes and the network it makes are removed at its end, and
nothing else is. Python 3.9 or later, standard library only; needs docker.
"""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import queue
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

STATE = "/var/lib/callgate"
BINARIES = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")
HARDENED = (
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--tmpfs=/tmp:mode=1777,size=64m,noexec,nosuid,nodev",
)
# Every sandbox probe of Linux, the network families of #620 among them.
PROBES = {
    "read_ssh", "write_outside", "fork", "ptrace", "exec", "inherited_fd", "connect",
    "unix", "dns", "raw", "af_alg", "packet", "netlink", "vsock", "parent_env",
}
SECONDS = 60
NAME = f"callgate-smoke-{os.getpid()}-{secrets.token_hex(3)}"

SCENARIO = {
    "name": "crm",
    "tools": [{
        "name": "get_customer",
        "description": "Get a customer.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
    }],
    "responses": {"get_customer": {"json": {"id": "c_77", "orders": 14}}},
}


def docker(*args, env=None, check=True):
    """Runs docker to its end, within SECONDS."""
    done = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=SECONDS,
        env={**os.environ, **(env or {})}, stdin=subprocess.DEVNULL,
    )
    if check and done.returncode != 0:
        raise AssertionError(f"docker {args[0]} exited {done.returncode}: {(done.stderr or done.stdout)[-600:]}")
    return done


class Smoke:
    def __init__(self, image, binaries, mock, work):
        self.image, self.binaries, self.mock, self.work = image, binaries, mock, work
        self.volume = f"{NAME}-state"

    def config(self, name, text):
        path = self.work / name
        path.write_text("version = 1\n" + text, encoding="utf-8")
        path.chmod(0o644)
        return path

    def args(self, config=None, volume=False, network="none", extra=()):
        """`docker run`'s arguments up to the image, as the docs recommend."""
        args = ["run", "--rm", "--pull=never", *HARDENED, f"--network={network}", *extra]
        if volume:
            args.append(f"--volume={self.volume}:{STATE}")
        if config:
            args.append(f"--volume={config}:{STATE}/callgate.toml:ro")
        return [*args, self.image]

    def doctor(self, config=None, env=None, **more):
        """`doctor --json`'s checks by name. A failing check is exit status 1."""
        done = docker(*self.args(config, **more), "doctor", "--json", env=env, check=False)
        try:
            return {check["name"]: check for check in json.loads(done.stdout)["checks"]}
        except (ValueError, KeyError):
            raise AssertionError(f"doctor printed no document: {(done.stderr or done.stdout)[-600:]}") from None

    # The rows.

    def ops_004_the_image_runs_callgate_as_an_unprivileged_user(self):
        config = json.loads(docker("image", "inspect", self.image).stdout)[0]["Config"]
        user = (config.get("User") or "").split(":")
        assert len(user) == 2 and all(part.isdigit() and int(part) > 0 for part in user), \
            f"the user is {config.get('User')!r}, not a numeric user and group other than root"
        entry = config.get("Entrypoint") or []
        assert len(entry) == 1 and entry[0].rsplit("/", 1)[-1] == "callgate", f"ENTRYPOINT is {entry}"
        assert config.get("Cmd") == ["serve", "--stdio"], f"CMD is {config.get('Cmd')}"
        # A plain word in a call's arguments is read as a path from here too:
        # in the state directory, every call would be refused (protected_path).
        assert not (config.get("WorkingDir") or "/").startswith(STATE), "the working directory is the state directory"
        assert not [name for name in config.get("Env") or [] if name.startswith("CALLGATE_SECRET")], "a secret is in the image"

    def ops_004_the_image_holds_the_archives_binaries_and_nothing_else_to_run(self):
        made = docker("create", "--pull=never", self.image).stdout.strip()
        try:
            exported = self.work / "root.tar"
            docker("export", "--output", str(exported), made)
        finally:
            docker("rm", made)
        found, scripts, names, roots = {}, {}, set(), 0
        with tarfile.open(exported) as root:
            for member in root:
                names.add(member.name)
                if not member.isfile():
                    continue
                content = root.extractfile(member)
                head = content.read(4)
                if head.startswith(b"#!"):
                    line = (head + content.read(256))[2:].split(b"\n")[0].split()
                    scripts[member.name] = line[0].decode(errors="replace").lstrip("/") if line else ""
                elif head.startswith(b"\x7fELF"):
                    found[member.name] = hashlib.sha256(head + content.read()).hexdigest()
                elif member.name == "etc/ssl/certs/ca-certificates.crt":
                    roots = (head + content.read()).count(b"BEGIN CERTIFICATE")
        want = {f"usr/local/bin/{name}": hashlib.sha256((self.binaries / name).read_bytes()).hexdigest() for name in BINARIES}
        assert found == want, f"the image's executables are {found}, the archive's are {want}"
        # The base's own files may hold a script; it runs only with its interpreter.
        shells = {name for name in names if re.fullmatch(r"(usr/)?bin/(ba|da|a|z|k)?sh|(usr/)?bin/busybox", name)}
        runnable = {name: by for name, by in scripts.items() if by in names or f"usr/{by}" in names}
        assert not shells and not runnable, f"shells {shells}, scripts that can run {runnable}"
        assert roots > 50, f"the image holds {roots} CA roots"

    def ops_004_doctor_finds_every_sandbox_probe_refused(self):
        for network in ("none", "bridge"):
            check = self.doctor(network=network)["sandbox"]
            details = check.get("details") or {}
            print(f"     {network}: {check['status']}: {check['message']}")
            assert check["status"] in ("ok", "warn"), f"{network}: {check}"
            assert set(details.get("probes_refused", [])) == PROBES, f"{network}: {details.get('probes_refused')}"
            assert details.get("landlock_abi") and details.get("seccomp") is True, f"{network}: {details}"

    def ops_004_a_client_for_tls_finds_the_cas_roots(self):
        config = self.config("tls.toml", '[server.far]\nurl = "https://far.invalid/mcp"\n')
        message = self.doctor(config)["servers"]["message"]
        # No name resolves here: without roots it fails before it looks.
        assert "far" in message and "could not set up the HTTP client" not in message, message

    def ops_004_an_env_secret_is_read_and_the_keychain_is_named_as_missing(self):
        server = '[server.a]\nurl = "http://127.0.0.1:9/mcp"\nauth = "secret:tok"\n'
        env = {
            "CALLGATE_SECRET_TOK": secrets.token_hex(12),
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC": base64.b64encode(secrets.token_bytes(32)).decode(),
        }
        config = self.config("env.toml", '[secrets]\nbackend = "env"\n' + server)
        # By name: docker takes each value from its environment.
        check = self.doctor(config, env=env, extra=[f"--env={name}" for name in env])["secrets"]
        assert check["status"] == "ok", check
        check = self.doctor(self.config("keychain.toml", server))["secrets"]
        assert check["status"] == "fail" and "env" in check["message"] and "file" in check["message"], check

    def ops_004_a_session_calls_a_tool_directly_and_from_a_script(self):
        network, mock = f"{NAME}-net", f"{NAME}-mock"
        docker("network", "create", "--internal", network)
        docker("volume", "create", self.volume)
        scenario = self.work / "scenario.json"
        scenario.write_text(json.dumps(SCENARIO), encoding="utf-8")
        scenario.chmod(0o644)
        # Its stdin stays open: the mock ends when it closes.
        docker(
            "run", "--detach", "--interactive", "--pull=never", f"--name={mock}", *HARDENED,
            f"--network={network}", "--network-alias=mock",
            f"--volume={self.mock}:/mock-mcp-server:ro", f"--volume={scenario}:/scenario.json:ro",
            "--entrypoint=/mock-mcp-server", self.image,
            "--scenario", "/scenario.json", "--record", "/tmp/calls.jsonl",
            "--http", "0.0.0.0:8080", "--http-host", "mock",
        )
        for _ in range(SECONDS * 5):
            state = docker("inspect", "--format={{.State.Running}}", mock).stdout.strip()
            if "listening " in docker("logs", mock).stdout:
                break
            assert state == "true", f"the mock server ended: {docker('logs', mock).stderr[-600:]}"
            time.sleep(0.2)
        else:
            raise AssertionError(f"the mock server did not start: {docker('logs', mock).stderr[-600:]}")
        config = self.config("session.toml", (
            '[server.crm]\nurl = "http://mock:8080/mcp"\n'
            '[[rule]]\nid = "crm"\ntools = ["crm.get_customer"]\nverdict = "allow"\n'
        ))
        run = self.args(config, volume=True, network=network)
        docker(*run, "tools", "list")
        docker(*run, "tools", "accept", "--all")
        with Session(run) as session:
            tools = {tool["name"] for tool in session.ask("tools/list", {})["tools"]}
            assert {"search_tools", "call_tool", "execute_code"} <= tools, tools
            answer = session.call("call_tool", {"tool": "crm.get_customer", "arguments": {"id": "c_77"}})
            assert "c_77" in json.dumps(answer), answer
            answer = session.call("execute_code", {"code": 'r = crm.get_customer(id="c_77")\nprint(r["orders"] + 28)'})
            assert "42" in json.dumps(answer), answer
        listed = json.loads(docker(*self.args(config, volume=True), "runs", "list", "--json").stdout)
        runs = sorted((run["mode"], run["status"], run["calls"]) for run in listed["runs"])
        assert runs == [("code", "ok", 1), ("direct", "ok", 1)], runs

    def clean(self):
        """Removes what this run made, by the names it gave them."""
        for args in (
            ("rm", "--force", "--volumes", f"{NAME}-mock"),
            ("volume", "rm", "--force", self.volume),
            ("network", "rm", f"{NAME}-net"),
        ):
            docker(*args, check=False)


class Session:
    """An MCP client over the stdio of `serve`, the image's default command."""

    def __init__(self, run):
        self.process = subprocess.Popen(
            ["docker", run[0], "--interactive", *run[1:]], text=True, encoding="utf-8",
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.lines, self.errors, self.last = queue.Queue(), [], 0
        threading.Thread(target=self.read, daemon=True).start()
        threading.Thread(target=lambda: self.errors.extend(self.process.stderr), daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def ask(self, method, params):
        self.last += 1
        self.send({"id": self.last, "method": method, "params": params})
        while True:
            try:
                line = self.lines.get(timeout=SECONDS)
            except queue.Empty:
                raise AssertionError(f"no answer to {method} in {SECONDS} s: {self.errors[-5:]}") from None
            assert line is not None, f"serve ended before it answered {method}: {self.errors[-5:]}"
            answer = json.loads(line)
            if answer.get("id") == self.last and "method" not in answer:
                assert "result" in answer, answer
                return answer["result"]

    def call(self, tool, arguments):
        result = self.ask("tools/call", {"name": tool, "arguments": arguments})
        assert not result.get("isError"), result
        return result

    def __enter__(self):
        self.ask("initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "image-smoke", "version": "0"},
        })
        self.send({"method": "notifications/initialized"})
        return self

    def __exit__(self, kind, *_):
        self.process.stdin.close()
        try:
            status = self.process.wait(SECONDS)
        except subprocess.TimeoutExpired:
            self.process.kill()
            status = "none: it did not end with its client"
        if kind is None:
            assert status == 0, f"serve's exit status is {status}: {self.errors[-5:]}"


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--image", required=True)
    parser.add_argument("--binaries", required=True, type=pathlib.Path)
    parser.add_argument("--mock", required=True, type=pathlib.Path)
    given = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][\w.:/@-]*", given.image):
        parser.error("--image is not an image reference")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="callgate-smoke-") as work:
        smoke = Smoke(given.image, given.binaries.resolve(), given.mock.resolve(), pathlib.Path(work))
        rows = [name for name in vars(Smoke) if name.startswith("ops_004_")]
        try:
            for name in rows:
                try:
                    getattr(smoke, name)()
                    print(f"ok   {name}")
                except (AssertionError, OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
                    failed += 1
                    print(f"FAIL {name}: {error}")
        finally:
            smoke.clean()
    print(f"{len(rows) - failed} of {len(rows)} rows passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
