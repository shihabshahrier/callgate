#!/usr/bin/env python3
"""ops_004: the smoke test of callgate's container image (#692, criteria 1, 2, 4, 5 and 7).

Usage: image-smoke.py --image REF --binaries DIR --roots FILE --mock FILE

  --image     the image to test, already loaded (`docker load`); never pulled
  --binaries  the directory with the platform archive's four binaries, which
              the image's must equal by SHA-256
  --roots     the CA bundle `cargo xtask package roots` writes, which the
              image's must equal
  --mock      the test kit's mock-mcp-server, built static (musl)

Every container runs as docs/reference/docker.md recommends: a read-only root,
no capability, no-new-privileges, a tmpfs at /tmp and docker's own default
seccomp profile. The mock server runs in a second container of the same image,
on a network with no route out. No secret but throwaway values made here.

One line per row, `ok` or `FAIL`; exit status 1 when a row failed. The
containers, the volumes and the network it makes are removed at its end, and
nothing else is. Python 3.10 or later, standard library only; needs docker and
openssl.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import pathlib
import queue
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent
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
# The families a container cannot open even without callgate's sandbox, as
# measured. Any other refused by stand-in was never tried against ours.
STAND_IN = {"raw", "af_alg", "packet", "vsock"}
ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
# Where the image's CA roots are, and what docker itself puts in a container.
ROOTS = "/etc/ssl/certs/ca-certificates.crt"
DOCKERS_OWN = {".dockerenv", "dev/console", "etc/hostname", "etc/hosts", "etc/mtab", "etc/resolv.conf"}
DOCKERS_FOLDERS = {"dev", "dev/pts", "dev/shm", "proc", "sys"}
# Every directory of the image, with its mode and owner; docs/reference/docker.md
# names the ones that are not root's.
FOLDERS = {
    **dict.fromkeys((
        "etc", "etc/ssl", "etc/ssl/certs", "home", "usr", "usr/local", "usr/local/bin", "usr/share", "usr/share/doc",
        "usr/share/doc/callgate", "usr/share/doc/callgate/licenses", "var", "var/lib",
    ), ("0o755", 0, 0)),
    "tmp": ("0o1777", 0, 0),
    "home/nonroot": ("0o700", 65532, 65532),
    "var/lib/callgate": ("0o700", 65532, 65532),
}
# The image's whole environment, as that page gives it, and what docker adds.
ENVIRONMENT = {"HOME": "/home/nonroot", "XDG_CONFIG_HOME": "/var/lib", "XDG_DATA_HOME": "/var/lib"}
DOCKERS_ENVIRONMENT = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
SECONDS = 60
NAME = f"callgate-smoke-{os.getpid()}-{secrets.token_hex(3)}"

# A server with a secret that is never started: only `secrets` is read.
SECRET_SERVER = '[server.a]\nurl = "http://127.0.0.1:9/mcp"\nauth = "secret:tok"\n'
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


def mac_key():
    return base64.b64encode(secrets.token_bytes(32)).decode()


class Smoke:
    def __init__(self, image, binaries, roots, mock, work):
        self.image, self.binaries, self.roots, self.mock, self.work = image, binaries, roots, mock, work
        self.containers = []
        self.volume, self.network, self.mock_name = f"{NAME}-state", f"{NAME}-net", f"{NAME}-mock"
        self.address = None

    def name(self):
        """A name for a container, so that `clean` can remove one that outlives its command."""
        self.containers.append(f"{NAME}-{len(self.containers)}")
        return f"--name={self.containers[-1]}"

    def config(self, name, text):
        path = self.work / name
        path.write_text("version = 1\n" + text, encoding="utf-8")
        path.chmod(0o644)
        return path

    def args(self, config=None, volume=False, network="none", extra=()):
        """`docker run`'s arguments up to the image, as the docs recommend."""
        args = ["run", "--rm", "--pull=never", self.name(), *HARDENED, f"--network={network}", *extra]
        if volume:
            args.append(f"--volume={self.volume}:{STATE}")
        if config:
            args.append(f"--volume={config}:{STATE}/callgate.toml:ro")
        return [*args, self.image]

    def doctor(self, config=None, env=None, args=None, hidden=None, **more):
        """`doctor --json`'s checks by name. A failing check is exit status 1.
        No value of `env` or of `hidden`, a secret's, is in what it prints."""
        done = docker(*(args or self.args(config, **more)), "doctor", "--json", env=env, check=False)
        leaked = [name for name, value in {**(env or {}), **(hidden or {})}.items() if value in done.stdout + done.stderr]
        assert not leaked, f"doctor printed the value of {leaked}"
        try:
            return {check["name"]: check for check in json.loads(done.stdout)["checks"]}
        except (ValueError, KeyError):
            raise AssertionError(f"doctor printed no document: {(done.stderr or done.stdout)[-600:]}") from None

    def servers(self):
        """The network with no route out and the mock server on it, made once:
        the mock's address there."""
        if self.address:
            return self.address
        docker("network", "create", "--internal", self.network)
        scenario = self.work / "scenario.json"
        scenario.write_text(json.dumps(SCENARIO), encoding="utf-8")
        scenario.chmod(0o644)
        # Its stdin stays open: the mock ends when it closes.
        docker(
            "run", "--detach", "--interactive", "--pull=never", f"--name={self.mock_name}", *HARDENED,
            f"--network={self.network}", "--network-alias=mock",
            f"--volume={self.mock}:/mock-mcp-server:ro", f"--volume={scenario}:/scenario.json:ro",
            "--entrypoint=/mock-mcp-server", self.image,
            "--scenario", "/scenario.json", "--record", "/tmp/calls.jsonl",
            "--http", "0.0.0.0:8080", "--http-host", "mock",
        )
        for _ in range(SECONDS * 5):
            state = docker("inspect", "--format={{.State.Running}}", self.mock_name).stdout.strip()
            if "listening " in docker("logs", self.mock_name).stdout:
                break
            assert state == "true", f"the mock server ended: {docker('logs', self.mock_name).stderr[-600:]}"
            time.sleep(0.2)
        else:
            raise AssertionError(f"the mock server did not start: {docker('logs', self.mock_name).stderr[-600:]}")
        address = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        self.address = docker("inspect", f"--format={address}", self.mock_name).stdout.strip()
        return self.address

    # The rows.

    def ops_004_the_image_runs_callgate_as_an_unprivileged_user(self):
        image = json.loads(docker("image", "inspect", self.image).stdout)[0]
        machine = docker("info", "--format={{.Architecture}}").stdout.strip()
        assert image["Architecture"] == ARCHITECTURES.get(machine), \
            f"the image is for {image['Architecture']} and this machine is {machine}: no row counts under emulation"
        config = image["Config"]
        user = (config.get("User") or "").split(":")
        assert len(user) == 2 and all(part.isdigit() and int(part) > 0 for part in user), \
            f"the user is {config.get('User')!r}, not a numeric user and group other than root"
        entry = config.get("Entrypoint") or []
        assert len(entry) == 1 and entry[0].rsplit("/", 1)[-1] == "callgate", f"ENTRYPOINT is {entry}"
        assert config.get("Cmd") == ["serve", "--stdio"], f"CMD is {config.get('Cmd')}"
        # A plain word in a call's arguments is read as a path from here too:
        # in the state directory, every call would be refused (protected_path).
        assert not (config.get("WorkingDir") or "/").startswith(STATE), "the working directory is the state directory"
        entries = config.get("Env") or []
        environment = dict(entry.split("=", 1) for entry in entries)
        assert len(entries) == len(environment) and environment == {**ENVIRONMENT, **DOCKERS_ENVIRONMENT}, \
            f"the image's environment is {sorted(entries)}"
        # Every step is one of the Dockerfile's, and none takes a build argument.
        steps = docker("history", "--no-trunc", "--format={{.CreatedBy}}", self.image).stdout.splitlines()
        other = [step for step in steps if not re.match("(COPY|ENV|WORKDIR|USER|ENTRYPOINT|CMD) ", step)]
        assert steps and not other, f"the image's history has {other or 'no step'}"

    def ops_004_the_image_holds_the_archives_binaries_the_roots_and_no_other_file(self):
        made = docker("create", "--pull=never", self.name(), self.image).stdout.strip()
        try:
            exported = self.work / "root.tar"
            docker("export", "--output", str(exported), made)
        finally:
            docker("rm", made)
        files, folders = {}, {}
        with tarfile.open(exported) as root:
            for member in root:
                if member.isdir():
                    folders[member.name] = (oct(member.mode), member.uid, member.gid)
                elif member.name not in DOCKERS_OWN:
                    content = hashlib.sha256(root.extractfile(member).read()).hexdigest() if member.isfile() else "no file"
                    files[member.name] = (content, oct(member.mode), member.uid, member.gid)
        assert self.roots.read_bytes().count(b"BEGIN CERTIFICATE") > 100, "the bundle given is not the crate's roots"
        # Each file of the image: where it is from here, and its mode.
        source = {f"usr/local/bin/{name}": (self.binaries / name, "0o755") for name in BINARIES}
        source[ROOTS.lstrip("/")] = (self.roots, "0o644")
        texts = re.findall(r"licenses/[\w.-]+\.txt", (REPOSITORY / "NOTICE").read_text(encoding="utf-8"))
        for name in ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES", *texts):
            source[f"usr/share/doc/callgate/{name}"] = (REPOSITORY / name, "0o644")
        want = {name: (hashlib.sha256(path.read_bytes()).hexdigest(), mode, 0, 0) for name, (path, mode) in source.items()}
        wrong = {name: {"image": files.get(name), "wanted": want.get(name)} for name in files.keys() | want.keys()
                 if files.get(name) != want.get(name)}
        assert not wrong, f"files that are not as staged: {wrong}"
        folders = {name: folder for name, folder in folders.items() if name not in DOCKERS_FOLDERS}
        wrong = {name: folders.get(name, "missing") for name in folders.keys() | FOLDERS.keys()
                 if folders.get(name) != FOLDERS.get(name)}
        assert not wrong, f"directories that are not as staged: {wrong}"

    def ops_004_a_plain_docker_run_works_too(self):
        # With no flag at all, and as a user no file in the image names.
        for user in ((), ("--user=4242:4242",)):
            args = ["run", "--rm", "--pull=never", self.name(), *user, self.image]
            check = self.doctor(args=args)["sandbox"]
            assert check["status"] in ("ok", "warn") and set(check["details"]["probes_refused"]) == PROBES, check

    def ops_004_doctor_finds_every_sandbox_probe_refused(self):
        options = json.loads(docker("info", "--format={{json .SecurityOptions}}").stdout)
        assert "name=seccomp,profile=builtin" in options, f"docker's default seccomp profile is not on: {options}"
        for network in ("none", "bridge"):
            check = self.doctor(network=network)["sandbox"]
            details = check.get("details") or {}
            print(f"     {network}: {check['status']}: {check['message']}")
            assert check["status"] in ("ok", "warn"), f"{network}: {check}"
            assert set(details.get("probes_refused", [])) == PROBES, f"{network}: {details.get('probes_refused')}"
            assert "stand_in" in details, f"{network}: doctor does not say what was refused by stand-in: {details}"
            stand_in = set(details["stand_in"])
            print(f"     {network}: refused by stand-in: {sorted(stand_in)}")
            assert stand_in <= STAND_IN, f"{network}: never tried against callgate's sandbox: {stand_in - STAND_IN}"
            assert details.get("landlock_abi") and details.get("seccomp") is True, f"{network}: {details}"

    def ops_004_a_private_ca_is_refused_until_its_bundle_is_mounted(self):
        front = TlsFront(self.work, (self.servers(), 8080))
        config = self.config("tls.toml", f'[server.crm]\nurl = "https://mock:{front.port}/mcp"\n')
        # The front is a process of this machine, on its loopback, so this row
        # alone runs callgate on the machine's network: a firewall may drop
        # what a container sends to its host. The mock stays where it is.
        run = {"network": "host", "extra": ["--add-host=mock:127.0.0.1"]}
        try:
            check = self.doctor(config, **run)["servers"]
            # callgate's own message does not say why, so the refusal is read
            # from the alert it sends the front.
            refused = " ".join(front.refused).upper().replace(" ", "_")
            assert check["status"] == "fail" and "UNKNOWN_CA" in refused, f"{check}; the front saw {front.refused}"
            front.refused.clear()
            mounted = [f"--volume={front.ca}:{ROOTS}:ro"]
            named = [f"--volume={front.ca}:/ca.crt:ro", "--env=SSL_CERT_FILE=/ca.crt"]
            # The image's own bundle, its header lines and all, with the private
            # CA at its end: callgate reads the file the image ships to the end.
            both = self.work / "both.crt"
            both.write_bytes(self.roots.read_bytes() + front.ca.read_bytes())
            both.chmod(0o644)
            appended = [f"--volume={both}:{ROOTS}:ro"]
            for bundle in (mounted, named, appended):
                check = self.doctor(config, network="host", extra=[*run["extra"], *bundle])["servers"]
                assert [server["status"] for server in check["details"]["servers"]] == ["ok"], check
                assert not front.refused, front.refused
        finally:
            front.close()

    def ops_004_an_env_secret_is_read_and_the_keychain_is_named_as_missing(self):
        env = {
            "CALLGATE_SECRET_TOK": secrets.token_hex(12),
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC": mac_key(),
        }
        config = self.config("env.toml", '[secrets]\nbackend = "env"\n' + SECRET_SERVER)
        # By name: docker takes each value from its environment.
        check = self.doctor(config, env=env, extra=[f"--env={name}" for name in env])["secrets"]
        assert check["status"] == "ok", check
        check = self.doctor(self.config("keychain.toml", SECRET_SERVER))["secrets"]
        assert check["status"] == "fail" and "env" in check["message"] and "file" in check["message"], check

    def ops_004_a_file_secret_is_read_from_the_volume(self):
        # As docs/reference/docker.md says: a tar gives the file its owner and
        # mode, since the image has no shell to make it with.
        values = {"tok": secrets.token_hex(12), "callgate.journal-mac": mac_key()}
        text = "".join(f'"{name}" = "{value}"\n' for name, value in values.items()).encode()
        info = tarfile.TarInfo("secrets.toml")
        info.size, info.mode, info.uid, info.gid = len(text), 0o600, 65532, 65532
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w") as archive:
            archive.addfile(info, io.BytesIO(text))
        volume = f"--volume={self.volume}:{STATE}"
        made = docker("create", "--pull=never", self.name(), volume, self.image).stdout.strip()
        subprocess.run(["docker", "cp", "--archive", "-", f"{made}:{STATE}/"],
                       input=packed.getvalue(), check=True, capture_output=True, timeout=SECONDS)
        docker("rm", made)
        config = self.config("file.toml", '[secrets]\nbackend = "file"\n' + SECRET_SERVER)
        check = self.doctor(config, volume=True, hidden=values)["secrets"]
        assert check["status"] == "ok" and "tok" in check["message"], check

    def ops_004_a_session_calls_a_tool_directly_and_from_a_script(self):
        self.servers()
        network = self.network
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
            assert answer == {"id": "c_77", "orders": 14}, answer
            answer = session.call("execute_code", {"code": 'r = crm.get_customer(id="c_77")\nprint(r["orders"] + 28)'})
            assert answer["output"] == "42\n", answer
        listed = json.loads(docker(*self.args(config, volume=True), "runs", "list", "--json").stdout)
        runs = sorted((run["mode"], run["status"], run["calls"]) for run in listed["runs"])
        assert runs == [("code", "ok", 1), ("direct", "ok", 1)], runs

    def clean(self):
        """Removes what this run made, by the names it gave them."""
        for args in (
            ("rm", "--force", "--volumes", self.mock_name, *self.containers),
            ("volume", "rm", "--force", self.volume),
            ("network", "rm", self.network),
        ):
            docker(*args, check=False)


class TlsFront:
    """TLS in front of the mock, on this machine: a certificate for the name
    `mock`, signed by a private CA made here."""

    def __init__(self, work, target):
        self.ca, key, leaf = work / "ca.crt", work / "ca.key", work / "leaf.pem"
        request, names = work / "leaf.csr", work / "names"
        names.write_text("subjectAltName=DNS:mock\n", encoding="utf-8")
        curve = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
        for args in (
            ("req", "-x509", *curve, "-keyout", key, "-out", self.ca, "-days", "2", "-subj", "/CN=callgate smoke CA"),
            ("req", *curve, "-keyout", work / "leaf.key", "-out", request, "-subj", "/CN=mock"),
            ("x509", "-req", "-in", request, "-CA", self.ca, "-CAkey", key, "-CAcreateserial", "-days", "2",
             "-extfile", names, "-out", leaf),
        ):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=SECONDS)
        self.ca.chmod(0o644)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(leaf, work / "leaf.key")
        self.target, self.refused = target, []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        # One request at a time: the mock's answers are whole, not streams.
        try:
            with self.context.wrap_socket(client, server_side=True) as near, \
                    socket.create_connection(self.target, timeout=SECONDS) as far:
                near.settimeout(0.02)
                far.settimeout(0.02)
                while True:
                    for source, sink in ((near, far), (far, near)):
                        try:
                            data = source.recv(65536)
                        except TimeoutError:
                            continue
                        if not data:
                            return
                        sink.sendall(data)
        except ssl.SSLError as error:
            self.refused.append(str(error))
            client.close()
        except OSError:
            client.close()

    def close(self):
        self.listener.close()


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
        return result.get("structuredContent") or json.loads(result["content"][0]["text"])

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
    parser.add_argument("--roots", required=True, type=pathlib.Path)
    parser.add_argument("--mock", required=True, type=pathlib.Path)
    given = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][\w.:/@-]*", given.image):
        parser.error("--image is not an image reference")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="callgate-smoke-") as work:
        smoke = Smoke(given.image, given.binaries.resolve(), given.roots.resolve(), given.mock.resolve(), pathlib.Path(work))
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
    # A run that tried nothing has not passed.
    return 1 if failed or not rows else 0


if __name__ == "__main__":
    sys.exit(main())
