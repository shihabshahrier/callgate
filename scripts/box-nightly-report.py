#!/usr/bin/env python3
"""The dev box's nightly checks (#83, #86): the report side.

Runs as ubuntu after callgate-nightly.service (as ghrunner) has written a run
directory. The run side may have run code from anywhere, so this side treats
the directory as untrusted data: it executes and sources nothing from it, reads
only summary.json and the crash inputs that summary names, opens every path
component without following symlinks, and checks summary.json against schema 1
(box-nightly.sh describes it) before using any of it. Every text from the run
goes into a code span or a code block. It then posts the summary on the
tracking issue, and an issue for each new crash, with this user's gh login.

A crash issue carries a reproducer for a parser of untrusted input, so the
report posts only to a private repository (#540). Before anything else that
calls gh (the search for a known crash already writes the state), it reads
the repository's visibility once, with the same gh. Only the exact answer
PRIVATE lets it go on. Any other answer, one it cannot read, or a gh that
fails or times out stops it: it posts nothing, changes no state (so the runs
are reported the next time), prints one line naming the setting, and exits 1.

Usage: box-nightly-report.py [--expect-new] [--dry-run]

  --expect-new  a run has just finished: finding no new run directory is an
                error, posted on the tracking issue (the unit passes this)
  --dry-run     print what would be posted; call no gh and change no state

Settings, from the environment:
  BOX_NIGHTLY_ISSUE    the tracking issue's number (needed unless --dry-run)
  BOX_NIGHTLY_OUT      the run directories (default: /var/lib/callgate-nightly)
  BOX_NIGHTLY_STATE    this side's state: the runs reported and the known crashes
                       (default: ~/.local/state/callgate-nightly)
  BOX_NIGHTLY_GH_REPO  the repository to post on, <owner>/<name>, which must be
                       private (needed unless --dry-run; there is no default)
  BOX_NIGHTLY_GH       the gh command (default: gh); the tests use a fake

Exit status: 0 everything new was posted; 1 a post failed, a run had no
valid summary, or the repository is not private; 2 a setting is not valid.
"""

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SUMMARY_LIMIT = 256 * 1024
INPUT_LIMIT = 16 * 1024 * 1024
INLINE_INPUT_LIMIT = 4096
RUNS_PER_REPORT = 5
GH_TIMEOUT_SECONDS = 120

RUN_DIR = re.compile(r"\d{4}-\d{2}-\d{2}T\d{6}Z-(?:[0-9a-f]{7}|unfetched)")
RUN_ID = re.compile(r"\d{4}-\d{2}-\d{2}T\d{6}Z")
COMMIT = re.compile(r"[0-9a-f]{40}")
NIGHTLY = re.compile(r"nightly-\d{4}-\d{2}-\d{2}")
CHECK_NAME = re.compile(r"[A-Za-z0-9 _-]{1,80}")
TARGET = re.compile(r"[A-Za-z0-9_-]{1,64}")
KINDS = ("crash", "oom", "timeout", "leak")
LOCATION = re.compile(r"[A-Za-z0-9 _./:<>(),+=?-]{1,200}")
SIGNATURE = re.compile(r"box-nightly-crash-[0-9a-f]{16}")
INPUT_NAME = re.compile(r"(crash|oom|timeout|leak)-[A-Za-z0-9_.-]{1,100}")
GH_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
ISSUE_URL = re.compile(r"/issues/([0-9]+)\s*$")


class Invalid(Exception):
    """summary.json does not follow schema 1. The message names fields and
    limits, never the values found."""


def text(value, where, limit, *, multiline=False, pattern=None):
    """A text field: a string of at most `limit` characters, with no
    backtick (so a code span cannot end early) and no control or
    bidirectional-override character."""
    if not isinstance(value, str):
        raise Invalid(f"{where} is not a string")
    if len(value) > limit:
        raise Invalid(f"{where} is longer than {limit} characters")
    if "`" in value:
        raise Invalid(f"{where} contains a backtick")
    for char in value:
        code = ord(char)
        if multiline and char in "\n\t":
            continue
        if code < 0x20 or 0x7F <= code < 0xA0 or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            raise Invalid(f"{where} contains a control character")
    if pattern is not None and not pattern.fullmatch(value):
        raise Invalid(f"{where} does not have the expected form")
    return value


def fields(value, where, names):
    """An object with exactly these fields."""
    if not isinstance(value, dict):
        raise Invalid(f"{where} is not an object")
    if set(value) != set(names):
        missing = sorted(set(names) - set(value))
        if missing:
            raise Invalid(f"{where} lacks {', '.join(missing)}")
        raise Invalid(f"{where} has a field schema 1 does not have")
    return value


def whole(value, where, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise Invalid(f"{where} is not a whole number from {low} to {high}")
    return value


def validate(document, directory):
    """The summary in `document` (parsed JSON) when it follows schema 1 and
    matches its directory's name; Invalid otherwise."""
    summary = fields(
        document, "the summary", ("schema", "run", "commit", "nightly", "minutes", "checks", "crashes")
    )
    if type(summary["schema"]) is not int or summary["schema"] != 1:
        raise Invalid("schema is not 1")
    text(summary["run"], "run", 20, pattern=RUN_ID)
    if summary["commit"] is not None:
        text(summary["commit"], "commit", 40, pattern=COMMIT)
    if summary["nightly"] is not None:
        text(summary["nightly"], "nightly", 20, pattern=NIGHTLY)
    whole(summary["minutes"], "minutes", 0, 100_000)
    expected = f"{summary['run']}-{summary['commit'][:7] if summary['commit'] else 'unfetched'}"
    if directory != expected:
        raise Invalid("run and commit do not match the directory's name")

    checks = summary["checks"]
    if not isinstance(checks, list) or not 1 <= len(checks) <= 300:
        raise Invalid("checks is not a list of 1 to 300 checks")
    for index, check in enumerate(checks):
        where = f"checks[{index}]"
        fields(check, where, ("name", "result", "details"))
        text(check["name"], f"{where}.name", 80, pattern=CHECK_NAME)
        if check["result"] not in ("ok", "fail"):
            raise Invalid(f"{where}.result is not ok or fail")
        text(check["details"], f"{where}.details", 500)

    crashes = summary["crashes"]
    if not isinstance(crashes, list) or len(crashes) > 100:
        raise Invalid("crashes is not a list of at most 100 crashes")
    for index, crash in enumerate(crashes):
        where = f"crashes[{index}]"
        fields(crash, where, ("target", "kind", "location", "message", "signature", "input", "log"))
        target = text(crash["target"], f"{where}.target", 64, pattern=TARGET)
        if crash["kind"] not in KINDS:
            raise Invalid(f"{where}.kind is not one of {', '.join(KINDS)}")
        text(crash["location"], f"{where}.location", 200, pattern=LOCATION)
        text(crash["message"], f"{where}.message", 300)
        text(crash["signature"], f"{where}.signature", 40, pattern=SIGNATURE)
        parts = text(crash["input"], f"{where}.input", 200).split("/")
        if len(parts) != 3 or parts[0] != "crashes" or parts[1] != target or not INPUT_NAME.fullmatch(parts[2]):
            raise Invalid(f"{where}.input is not crashes/<target>/<kind>-<name>")
        if not parts[2].startswith(crash["kind"] + "-"):
            raise Invalid(f"{where}.input does not match its kind")
        text(crash["log"], f"{where}.log", 8000, multiline=True)
        if crash["log"].count("\n") > 100:
            raise Invalid(f"{where}.log has more than 100 lines")
    return summary


def open_beneath(directory_fd, relative, *, directory=False):
    """A file descriptor for `relative` inside `directory_fd`, opening every
    component without following a symlink."""
    parts = relative.split("/")
    fd = os.dup(directory_fd)
    try:
        for index, part in enumerate(parts):
            if part in ("", ".", ".."):
                raise Invalid("a path in the run directory is not a plain relative path")
            last = index == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            if not last or directory:
                flags |= os.O_DIRECTORY
            else:
                flags |= os.O_NONBLOCK
            try:
                next_fd = os.open(part, flags, dir_fd=fd)
            except OSError as error:
                raise Invalid(f"cannot open {relative} in the run directory without following a link") from error
            os.close(fd)
            fd = next_fd
        if not directory and not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Invalid(f"{relative} is not a regular file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_limited(fd, limit, what):
    size = os.fstat(fd).st_size
    if size > limit:
        raise Invalid(f"{what} is larger than {limit} bytes")
    chunks, total = [], 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise Invalid(f"{what} is larger than {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def unique_keys(pairs):
    """An object's fields, refusing a name given twice (json keeps the last)."""
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("a field is given twice")
    return dict(pairs)


def load_summary(run_fd, directory):
    fd = open_beneath(run_fd, "summary.json")
    try:
        raw = read_limited(fd, SUMMARY_LIMIT, "summary.json")
    finally:
        os.close(fd)
    try:
        document = json.loads(
            raw.decode("utf-8"), parse_constant=reject_constant, object_pairs_hook=unique_keys
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise Invalid("summary.json is not UTF-8 JSON with each field once") from error
    return validate(document, directory)


def describe_input(run_fd, relative):
    """The input's size and SHA-256, and its bytes when small enough to put
    in the issue."""
    fd = open_beneath(run_fd, relative)
    try:
        data = read_limited(fd, INPUT_LIMIT, relative)
    finally:
        os.close(fd)
    inline = data if len(data) <= INLINE_INPUT_LIMIT else None
    return len(data), hashlib.sha256(data).hexdigest(), inline


def code(value):
    """`value` as a code span for a table cell (its text has no backticks)."""
    return "`" + value.replace("|", "\\|") + "`" if value else "(none)"


def fenced(value):
    """`value` as a code block with a fence longer than any run of tildes in it."""
    longest = max((len(run) for run in re.findall(r"~+", value)), default=0)
    fence = "~" * max(3, longest + 1)
    return f"{fence}\n{value}\n{fence}"


class Reporter:
    def __init__(self, settings, dry_run):
        self.out = settings["out"]
        self.state = settings["state"]
        self.issue = settings["issue"]
        self.repo = settings["repo"]
        self.gh = settings["gh"]
        self.dry_run = dry_run
        self.failed = False

    # --- state ----------------------------------------------------------------

    def reported(self):
        try:
            return set((self.state / "reported").read_text().split())
        except FileNotFoundError:
            return set()

    def mark_reported(self, directory):
        if self.dry_run:
            return
        with open(self.state / "reported", "a") as file:
            file.write(directory + "\n")

    def known(self, signature):
        try:
            lines = (self.state / "known-crashes.tsv").read_text().splitlines()
        except FileNotFoundError:
            return None
        number = None
        for line in lines:
            parts = line.split("\t")
            if len(parts) == 2 and parts[0] == signature and parts[1].isdigit():
                number = int(parts[1])
        return number

    def remember(self, signature, number):
        if self.dry_run:
            return
        with open(self.state / "known-crashes.tsv", "a") as file:
            file.write(f"{signature}\t{number}\n")

    # --- gh -------------------------------------------------------------------

    def run_gh(self, *args):
        try:
            result = subprocess.run(
                [self.gh, *args], capture_output=True, text=True, timeout=GH_TIMEOUT_SECONDS, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"box-nightly-report: gh {args[0]} {args[1]} failed: {error}", file=sys.stderr)
            return None
        if result.returncode != 0:
            print(
                f"box-nightly-report: gh {args[0]} {args[1]} failed: {result.stderr.strip()[-500:]}",
                file=sys.stderr,
            )
            return None
        return result.stdout

    def post(self, body, *, title=None):
        """Posts a comment on the tracking issue, or an issue when `title` is
        given (returning its number). Prints instead in a dry run."""
        if self.dry_run:
            where = f"on #{self.issue}" if self.issue else "on the tracking issue"
            print(f"--- would post {'an issue: ' + title if title else where}")
            print(body)
            return 0
        with tempfile.NamedTemporaryFile("w", dir=self.state, prefix="body-", suffix=".md", delete=False) as file:
            file.write(body)
            path = file.name
        try:
            if title is None:
                posted = self.run_gh("issue", "comment", str(self.issue), "--repo", self.repo, "--body-file", path)
                return 0 if posted is not None else None
            created = self.run_gh(
                "issue", "create", "--repo", self.repo, "--title", title,
                "--label", "bug", "--label", "area/tru", "--body-file", path,
            )
            match = ISSUE_URL.search(created or "")
            return int(match.group(1)) if match else None
        finally:
            os.unlink(path)

    def issue_state(self, number):
        if self.dry_run:
            return "OPEN"
        state = self.run_gh("issue", "view", str(number), "--repo", self.repo, "--json", "state", "--jq", ".state")
        # A failed lookup counts as open: a duplicate issue is worse than a missed reopen.
        return (state or "OPEN").strip()

    def search(self, signature):
        if self.dry_run:
            return None
        found = self.run_gh(
            "issue", "list", "--repo", self.repo, "--state", "all",
            "--search", f'"{signature}" in:body', "--json", "number", "--jq", ".[].number",
        )
        for line in (found or "").split():
            if line.isdigit():
                return int(line)
        return None

    # --- reports --------------------------------------------------------------

    def private(self):
        """Whether the repository says it is private (#540): only the exact
        answer PRIVATE is. A failed, timed-out or other answer is not."""
        answer = self.run_gh("repo", "view", self.repo, "--json", "visibility", "--jq", ".visibility")
        if answer is not None and answer.strip() == "PRIVATE":
            return True
        print(
            "box-nightly-report: error: the repository BOX_NIGHTLY_GH_REPO names is not "
            "private, or gh did not say it is; nothing is posted and the runs are reported "
            "the next time",
            file=sys.stderr,
        )
        return False

    def report_all(self, expect_new):
        new = self.new_runs()
        # Read once, before the first gh call of the report: the search for
        # a known crash comes before its post and writes the state (#540).
        if (new or expect_new) and not self.dry_run and not self.private():
            return 1
        if not new and expect_new:
            self.failed = True
            if self.post(
                "[box-nightly] The nightly run finished without writing a summary. See "
                "`journalctl -u callgate-nightly.service` on the box."
            ) is None:
                print("box-nightly-report: error: cannot post on the tracking issue", file=sys.stderr)
        for directory in new:
            self.report(directory)
        return 1 if self.failed else 0

    def new_runs(self):
        done = self.reported()
        names = []
        with os.scandir(self.out) as entries:
            for entry in entries:
                if RUN_DIR.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False):
                    if entry.name not in done:
                        names.append(entry.name)
        return sorted(names)[:RUNS_PER_REPORT]

    def report(self, directory):
        place = self.out / directory
        try:
            out_fd = os.open(self.out, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                run_fd = open_beneath(out_fd, directory, directory=True)
            finally:
                os.close(out_fd)
            try:
                summary = load_summary(run_fd, directory)
                inputs = [describe_input(run_fd, crash["input"]) for crash in summary["crashes"]]
            finally:
                os.close(run_fd)
        except (Invalid, OSError) as error:
            reason = error if isinstance(error, Invalid) else "its directory cannot be read"
            self.failed = True
            body = (
                f"[box-nightly] The run in `{directory}` did not leave a summary.json that "
                f"follows schema 1 ({reason}), so nothing from it is posted. Its files are on "
                f"the box in `{place}/`."
            )
            if self.post(body) is not None:
                self.mark_reported(directory)
            return

        links = {}
        for crash, described in zip(summary["crashes"], inputs):
            links.setdefault(crash["target"], []).append(self.crash_link(summary, crash, described, place))
        if self.post(self.render(summary, links, place)) is None:
            self.failed = True
            print("box-nightly-report: error: cannot post the summary; it is reported next time", file=sys.stderr)
            return
        self.mark_reported(directory)

    def crash_link(self, summary, crash, described, place):
        """The issue for a crash, opened when the crash is new; the text for
        its check's details cell."""
        what = f"{crash['kind']} at {code(crash['location'])}"
        signature = crash["signature"]
        number = self.known(signature)
        searched = number is None
        if searched:
            number = self.search(signature)
        closed = None
        if number is not None:
            if self.issue_state(number) != "CLOSED":
                if searched:
                    self.remember(signature, number)
                return f"{what}: #{number} (known)"
            closed = number
        title = f"fuzz: {crash['target']} {crash['kind']} at {crash['location']}"
        created = self.post(self.render_crash(summary, crash, described, place, closed), title=title[:200])
        if created is None:
            self.failed = True
            return f"{what}: new, but the issue could not be opened"
        if self.dry_run:
            return f"{what}: new issue (dry run, not opened)"
        self.remember(signature, created)
        return f"{what}: #{created} (new)"

    def render(self, summary, links, place):
        failed = sum(check["result"] != "ok" for check in summary["checks"])
        total = len(summary["checks"])
        commit = summary["commit"] or "(not fetched)"
        verdict = f"all {total} checks passed" if failed == 0 else f"{failed} of {total} checks failed"
        lines = [
            f"[box-nightly] Run `{summary['run']}` on `main` at {commit}: {verdict}.",
            "",
            "| Check | Result | Details |",
            "|---|---|---|",
        ]
        for check in summary["checks"]:
            name = check["name"]
            target = name[len("fuzz "):] if name.startswith("fuzz ") else None
            details = "; ".join(links[target]) if target in links else code(check["details"])
            result = "ok" if check["result"] == "ok" else "**FAIL**"
            lines.append(f"| {code(name)} | {result} | {details} |")
        lines += [
            "",
            f"Took {summary['minutes']} min. Logs and crash inputs are on the box in `{place}/` (kept 30 days).",
        ]
        return "\n".join(lines) + "\n"

    def render_crash(self, summary, crash, described, place, closed):
        size, sha256, inline = described
        nightly = summary["nightly"] or "nightly"
        lines = [
            f"[box-nightly] The nightly fuzz run on the dev box found a new crash in {code(crash['target'])}.",
            "",
            "| | |",
            "|---|---|",
            f"| Target | {code(crash['target'])} |",
            f"| Kind | {crash['kind']} |",
            f"| Where | {code(crash['location'])} |",
            f"| Message | {code(crash['message'])} |",
            f"| Commit | {summary['commit'] or '(not fetched)'} |",
            f"| Input | {size} bytes, sha256 `{sha256}`, on the box at `{place}/{crash['input']}` (kept 30 days) |",
            f"| Signature | `{crash['signature']}` |",
        ]
        if closed is not None:
            lines += ["", f"The same signature was reported in #{closed}, which is closed, so this may be a regression."]
        lines += [
            "",
            "Reproduce it with the input saved as `crash.bin`:",
            "",
            "```sh",
            f"cargo +{nightly} fuzz run {crash['target']} crash.bin",
            "```",
            "",
        ]
        if inline is not None:
            lines += ["The input, in base64 (`base64 -d > crash.bin`):", "", fenced(base64.encodebytes(inline).decode().strip())]
        else:
            lines.append(f"The input is larger than {INLINE_INPUT_LIMIT} bytes; copy it from the box.")
        lines += [
            "",
            "The log, from the panic or error:",
            "",
            fenced(crash["log"]),
            "",
            "Later nightly runs match crashes to this issue by the signature. Close it when the fix is "
            "merged; if the crash comes back after that, the nightly run opens a new issue.",
        ]
        return "\n".join(lines) + "\n"


class SettingError(Exception):
    """A setting in the environment is not valid."""


def settings_from_environment(dry_run):
    environ = os.environ
    issue = environ.get("BOX_NIGHTLY_ISSUE", "")
    if issue and not re.fullmatch(r"[1-9][0-9]*", issue):
        raise SettingError("BOX_NIGHTLY_ISSUE must be an issue number")
    if not issue and not dry_run:
        raise SettingError("BOX_NIGHTLY_ISSUE is not set (or pass --dry-run)")
    repo = environ.get("BOX_NIGHTLY_GH_REPO", "")
    if repo and not GH_REPO.fullmatch(repo):
        raise SettingError("BOX_NIGHTLY_GH_REPO must be <owner>/<name>")
    if not repo and not dry_run:
        raise SettingError("BOX_NIGHTLY_GH_REPO is not set (or pass --dry-run)")
    out = Path(environ.get("BOX_NIGHTLY_OUT", "/var/lib/callgate-nightly"))
    state = Path(environ.get("BOX_NIGHTLY_STATE", Path.home() / ".local/state/callgate-nightly"))
    for name, path in (("BOX_NIGHTLY_OUT", out), ("BOX_NIGHTLY_STATE", state)):
        if not path.is_absolute():
            raise SettingError(f"{name} must be an absolute path")
    return {
        "issue": int(issue) if issue else None,
        "repo": repo or None,
        "out": out,
        "state": state,
        "gh": environ.get("BOX_NIGHTLY_GH", "gh"),
    }


def main(argv):
    flags = set(argv)
    if not flags <= {"--expect-new", "--dry-run"}:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    dry_run = "--dry-run" in flags
    try:
        settings = settings_from_environment(dry_run)
    except SettingError as error:
        print(f"box-nightly-report: error: {error}", file=sys.stderr)
        return 2
    settings["state"].mkdir(mode=0o700, parents=True, exist_ok=True)
    return Reporter(settings, dry_run).report_all("--expect-new" in flags)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
