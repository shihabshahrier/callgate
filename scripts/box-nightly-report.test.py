#!/usr/bin/env python3
"""Tests for box-nightly-report.py: whole runs of the reporter against run
directories written here, with a fake gh that records what it is asked to do.
The run side is untrusted, so most cases are hostile summaries and files.

The report posts only to a private repository (#540). It reads the
repository's visibility, before its first post, with

    gh repo view <owner>/<name> --json visibility [--jq .visibility]

which the fake answers `PRIVATE` unless a case says otherwise. A `gh` that
hangs is cut off by the reporter's GH_TIMEOUT_SECONDS, which those cases
set to 2 seconds (Box.report_with_timeout).

Usage: python3 -I box-nightly-report.test.py
"""

import base64
import hashlib
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPORTER = Path(__file__).resolve().parent / "box-nightly-report.py"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN = "2026-11-02T024100Z"
DIRECTORY = f"{RUN}-{COMMIT[:7]}"
SIGNATURE = "box-nightly-crash-c675a6e958666fed"

FAKE_GH = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, shutil, sys, time
    fake = os.environ["FAKE"]
    args = sys.argv[1:]
    with open(os.path.join(fake, "gh.log"), "a") as log:
        log.write(json.dumps(args) + "\\n")
    def value(flag):
        return args[args.index(flag) + 1] if flag in args else None
    if args[:2] == ["repo", "view"]:
        # The repository's visibility (#540): PRIVATE unless the case says.
        rest = args[2:]
        flags = {"--json": "visibility", "--jq": ".visibility"}
        positional = [a for i, a in enumerate(rest) if not a.startswith("-") and (i == 0 or rest[i - 1] not in flags)]
        known = all(a in flags or a in flags.values() or a in positional for a in rest)
        if len(positional) != 1 or value("--json") != "visibility" or value("--jq") not in (None, ".visibility") or not known:
            sys.stderr.write("fake gh: unexpected arguments\\n")
            sys.exit(3)
        if os.path.exists(os.path.join(fake, "visibility-fails")):
            sys.stderr.write("HTTP 502: Bad Gateway\\n")
            sys.exit(1)
        if os.path.exists(os.path.join(fake, "visibility-hangs")):
            time.sleep(30)
        raw = os.path.join(fake, "visibility-raw")
        if os.path.exists(raw):
            sys.stdout.write(open(raw).read())
            sys.exit(0)
        path = os.path.join(fake, "visibility")
        answer = open(path).read().strip() if os.path.exists(path) else "PRIVATE"
        print(answer if value("--jq") else json.dumps({"visibility": answer}))
        sys.exit(0)
    if os.path.exists(os.path.join(fake, "fail-" + args[1])):
        sys.stderr.write("HTTP 502: Bad Gateway\\n")
        sys.exit(1)
    posted = os.path.join(fake, "posted")
    if args[:2] == ["issue", "comment"]:
        count = len([n for n in os.listdir(posted) if n.startswith("comment-")])
        shutil.copy(value("--body-file"), os.path.join(posted, f"comment-{count + 1}.md"))
        print(f"https://github.com/o/r/issues/{args[2]}#issuecomment-1")
    elif args[:2] == ["issue", "create"]:
        with open(os.path.join(fake, "next-issue")) as file:
            number = int(file.read())
        with open(os.path.join(fake, "next-issue"), "w") as file:
            file.write(str(number + 1))
        shutil.copy(value("--body-file"), os.path.join(posted, f"issue-{number}.md"))
        with open(os.path.join(posted, f"issue-{number}.title"), "w") as file:
            file.write(value("--title"))
        print(f"https://github.com/o/r/issues/{number}")
    elif args[:2] == ["issue", "list"]:
        path = os.path.join(fake, "search")
        print(open(path).read() if os.path.exists(path) else "")
    elif args[:2] == ["issue", "view"]:
        path = os.path.join(fake, f"state-{args[2]}")
        print(open(path).read().strip() if os.path.exists(path) else "OPEN")
    else:
        sys.stderr.write("fake gh: unexpected arguments\\n")
        sys.exit(3)
    """
)


def crash(**changes):
    value = {
        "target": "beta",
        "kind": "crash",
        "location": "crates/callgate-proto/src/sandbox.rs:42:9",
        "message": "frame length 7 is over the limit 4",
        "signature": SIGNATURE,
        "input": "crashes/beta/crash-0123abcd",
        "log": "thread '<unnamed>' panicked at crates/callgate-proto/src/sandbox.rs:42:9:\nframe length 7 is over the limit 4",
    }
    value.update(changes)
    return value


def summary(**changes):
    value = {
        "schema": 1,
        "run": RUN,
        "commit": COMMIT,
        "nightly": "nightly-2026-10-31",
        "minutes": 70,
        "checks": [
            {"name": "red team", "result": "ok", "details": "3 tests run: 3 passed, 0 skipped"},
            {"name": "fuzz alpha", "result": "ok", "details": "1234 runs in 1800 s; corpus of 9 inputs"},
        ],
        "crashes": [],
    }
    value.update(changes)
    return value


def with_crash(**crash_changes):
    return summary(
        checks=[
            {"name": "red team", "result": "ok", "details": "3 tests run: 3 passed, 0 skipped"},
            {"name": "fuzz beta", "result": "fail", "details": "crash at crates/callgate-proto/src/sandbox.rs:42:9"},
        ],
        crashes=[crash(**crash_changes)],
    )


class Box:
    """An out directory, the reporter's state, and the fake gh's records."""

    def __init__(self, root):
        self.root = Path(root)
        self.out = self.root / "out"
        self.state = self.root / "state"
        self.fake = self.root / "fake"
        for path in (self.out, self.fake / "posted"):
            path.mkdir(parents=True)
        (self.fake / "next-issue").write_text("91")
        self.gh = self.root / "gh"
        self.gh.write_text(FAKE_GH)
        self.gh.chmod(0o755)
        # A file the reporter's user can read and the run must never get posted.
        self.secret = self.root / "hosts.yml"
        self.secret.write_text("oauth_token: gho_SECRETreporter123\n")

    def write_run(self, document, directory=DIRECTORY, files=None, raw=None):
        run = self.out / directory
        run.mkdir()
        body = raw if raw is not None else json.dumps(document).encode()
        (run / "summary.json").write_bytes(body)
        for relative, data in (files if files is not None else {"crashes/beta/crash-0123abcd": b"boom"}).items():
            path = run / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return run

    def report(self, *flags, **environment):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "FAKE": str(self.fake),
            "BOX_NIGHTLY_ISSUE": "7",
            "BOX_NIGHTLY_OUT": str(self.out),
            "BOX_NIGHTLY_STATE": str(self.state),
            "BOX_NIGHTLY_GH_REPO": "o/r",
            "BOX_NIGHTLY_GH": str(self.gh),
        }
        env.update(environment)
        env = {name: value for name, value in env.items() if value is not None}
        return subprocess.run(
            [sys.executable, "-I", str(REPORTER), *flags], env=env, capture_output=True, text=True, timeout=60
        )

    def report_with_timeout(self, seconds, *flags, **environment):
        """A report whose GH_TIMEOUT_SECONDS is `seconds`: the reporter is
        loaded as a module, the constant set, and its main run."""
        loader = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('reporter', sys.argv[1])\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            f"module.GH_TIMEOUT_SECONDS = {seconds}\n"
            "sys.exit(module.main(sys.argv[2:]))\n"
        )
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "FAKE": str(self.fake),
            "BOX_NIGHTLY_ISSUE": "7",
            "BOX_NIGHTLY_OUT": str(self.out),
            "BOX_NIGHTLY_STATE": str(self.state),
            "BOX_NIGHTLY_GH_REPO": "o/r",
            "BOX_NIGHTLY_GH": str(self.gh),
        }
        env.update(environment)
        return subprocess.run(
            [sys.executable, "-I", "-c", loader, str(REPORTER), *flags],
            env=env, capture_output=True, text=True, timeout=60,
        )

    def state_files(self):
        """Every file under the reporter's state directory."""
        if not self.state.exists():
            return []
        return sorted(path.relative_to(self.state).as_posix() for path in self.state.rglob("*"))

    def calls(self):
        path = self.fake / "gh.log"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def creates(self):
        return [call for call in self.calls() if call[:2] == ["issue", "create"]]

    def posted(self, name):
        return (self.fake / "posted" / name).read_text()

    def everything_posted(self):
        return "".join(path.read_text() for path in (self.fake / "posted").iterdir())


class ReporterTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.box = Box(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def assert_refused(self, result, *, reason):
        self.assertEqual(result.returncode, 1, result.stderr)
        comment = self.box.posted("comment-1.md")
        self.assertIn("did not leave a summary.json that follows schema 1", comment)
        self.assertIn(reason, comment)
        self.assertEqual(self.box.creates(), [], "an issue was opened from a refused summary")
        self.assertNotIn("SECRET", self.box.everything_posted())

    # --- a clean night ------------------------------------------------------

    def test_a_clean_night_posts_one_summary(self):
        self.box.write_run(summary(), files={})
        result = self.box.report("--expect-new")
        self.assertEqual(result.returncode, 0, result.stderr)
        comment = self.box.posted("comment-1.md")
        self.assertIn(f"[box-nightly] Run `{RUN}` on `main` at {COMMIT}: all 2 checks passed.", comment)
        self.assertIn("| `red team` | ok | `3 tests run: 3 passed, 0 skipped` |", comment)
        self.assertIn("Took 70 min.", comment)
        # The visibility read comes first (#540), then the one comment.
        self.assertEqual(
            [call[:3] for call in self.box.calls()], [["repo", "view", "o/r"], ["issue", "comment", "7"]]
        )

    def test_a_run_is_reported_once(self):
        self.box.write_run(summary(), files={})
        self.box.report("--expect-new")
        again = self.box.report()
        self.assertEqual(again.returncode, 0, again.stderr)
        # The second report finds nothing new, so it calls no gh at all, not
        # even the visibility read (#540).
        self.assertEqual(len(self.box.calls()), 2, "a run was reported twice")
        self.assertEqual([call[:2] for call in self.box.calls()], [["repo", "view"], ["issue", "comment"]])

    def test_a_finished_run_without_a_summary_is_reported_as_one(self):
        result = self.box.report("--expect-new")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("finished without writing a summary", self.box.posted("comment-1.md"))

    def test_a_partial_run_is_not_reported(self):
        self.box.write_run(summary(), directory=f"{RUN}.partial", files={})
        self.box.report()
        self.assertEqual(self.box.calls(), [])

    # --- crashes --------------------------------------------------------------

    def test_a_new_crash_opens_one_issue_and_the_summary_links_it(self):
        self.box.write_run(with_crash())
        result = self.box.report()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.box.creates()), 1)
        create = self.box.creates()[0]
        self.assertEqual(create[create.index("--title") + 1], "fuzz: beta crash at crates/callgate-proto/src/sandbox.rs:42:9")
        self.assertIn("--label", create)
        self.assertEqual([create[i + 1] for i, a in enumerate(create) if a == "--label"], ["bug", "area/tru"])
        issue = self.box.posted("issue-91.md")
        self.assertIn(base64.b64encode(b"boom").decode(), issue)
        self.assertIn(f"sha256 `{hashlib.sha256(b'boom').hexdigest()}`", issue)
        self.assertIn("cargo +nightly-2026-10-31 fuzz run beta crash.bin", issue)
        self.assertIn("| Message | `frame length 7 is over the limit 4` |", issue)
        self.assertIn(f"`{SIGNATURE}`", issue)
        comment = self.box.posted("comment-1.md")
        self.assertIn("| `fuzz beta` | **FAIL** | crash at `crates/callgate-proto/src/sandbox.rs:42:9`: #91 (new) |", comment)
        self.assertIn("1 of 2 checks failed.", comment)

    def test_the_same_crash_on_a_later_night_links_the_known_issue(self):
        self.box.write_run(with_crash())
        self.box.report()
        later = "2026-11-03T024100Z"
        self.box.write_run(with_crash() | {"run": later}, directory=f"{later}-{COMMIT[:7]}")
        result = self.box.report()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.box.creates()), 1, "a known crash opened another issue")
        self.assertIn(": #91 (known) |", self.box.posted("comment-2.md"))

    def test_a_crash_whose_issue_is_closed_opens_a_new_one_that_points_at_it(self):
        self.box.write_run(with_crash())
        self.box.report()
        (self.box.fake / "state-91").write_text("CLOSED")
        later = "2026-11-03T024100Z"
        self.box.write_run(with_crash() | {"run": later}, directory=f"{later}-{COMMIT[:7]}")
        self.box.report()
        self.assertEqual(len(self.box.creates()), 2)
        self.assertIn("reported in #91, which is closed", self.box.posted("issue-92.md"))
        self.assertIn(": #92 (new) |", self.box.posted("comment-2.md"))

    def test_a_crash_found_by_search_links_that_issue(self):
        (self.box.fake / "search").write_text("55\n")
        self.box.write_run(with_crash())
        self.box.report()
        self.assertEqual(self.box.creates(), [])
        self.assertIn(": #55 (known) |", self.box.posted("comment-1.md"))
        search = [call for call in self.box.calls() if call[:2] == ["issue", "list"]][0]
        self.assertEqual(search[search.index("--search") + 1], f'"{SIGNATURE}" in:body')
        self.assertIn(f"{SIGNATURE}\t55", (self.box.state / "known-crashes.tsv").read_text())

    def test_a_large_input_is_not_put_in_the_issue(self):
        self.box.write_run(with_crash(), files={"crashes/beta/crash-0123abcd": b"x" * 5000})
        self.box.report()
        issue = self.box.posted("issue-91.md")
        self.assertIn("5000 bytes", issue)
        self.assertIn("copy it from the box", issue)
        self.assertNotIn("eHh4", issue)

    def test_tildes_in_a_log_get_a_longer_fence(self):
        self.box.write_run(with_crash(log="before\n~~~~\nafter"))
        self.box.report()
        self.assertIn("~~~~~\nbefore\n~~~~\nafter\n~~~~~", self.box.posted("issue-91.md"))

    # --- hostile summaries ------------------------------------------------------

    def test_a_summary_that_is_not_json_is_refused(self):
        self.box.write_run(None, raw=b"{not json")
        self.assert_refused(self.box.report(), reason="not UTF-8 JSON")

    def test_an_oversized_summary_is_refused(self):
        self.box.write_run(None, raw=b" " * (256 * 1024 + 1))
        self.assert_refused(self.box.report(), reason="larger than")

    def test_an_unknown_field_is_refused_without_naming_it(self):
        self.box.write_run(summary(evil_field_name=1))
        self.assert_refused(self.box.report(), reason="a field schema 1 does not have")
        self.assertNotIn("evil_field_name", self.box.posted("comment-1.md"))

    def test_a_field_given_twice_is_refused(self):
        raw = json.dumps(summary()).replace('"minutes": 70', '"minutes": 70, "minutes": 1').encode()
        self.box.write_run(None, raw=raw)
        self.assert_refused(self.box.report(), reason="each field once")

    def test_a_schema_that_only_equals_one_is_refused(self):
        for schema in (1.0, True, "1", 2):
            with self.subTest(schema=schema):
                self.tearDown()
                self.setUp()
                self.box.write_run(summary(schema=schema))
                self.assert_refused(self.box.report(), reason="schema is not 1")

    def test_a_backtick_in_a_text_field_is_refused(self):
        hostile = summary(checks=[{"name": "red team", "result": "ok", "details": "ok` @everyone [x](https://evil)"}])
        self.box.write_run(hostile)
        self.assert_refused(self.box.report(), reason="checks[0].details contains a backtick")
        self.assertNotIn("evil", self.box.posted("comment-1.md"))

    def test_a_control_character_in_a_text_field_is_refused(self):
        self.box.write_run(with_crash(message="line‮override"))
        self.assert_refused(self.box.report(), reason="crashes[0].message contains a control character")

    def test_markdown_in_text_stays_inside_code(self):
        hostile = summary(checks=[{"name": "red team", "result": "ok", "details": "a | b @someone **bold**"}])
        self.box.write_run(hostile)
        self.box.report()
        self.assertIn("| `a \\| b @someone **bold**` |", self.box.posted("comment-1.md"))

    def test_a_location_outside_the_title_characters_is_refused(self):
        self.box.write_run(with_crash(location="x @owner #1"))
        self.assert_refused(self.box.report(), reason="crashes[0].location does not have the expected form")

    def test_a_summary_for_another_directory_is_refused(self):
        self.box.write_run(summary(run="2026-11-09T000000Z"))
        self.assert_refused(self.box.report(), reason="do not match the directory")

    def test_an_input_outside_the_crashes_directory_is_refused(self):
        self.box.write_run(with_crash(input="crashes/beta/../../../hosts.yml"))
        self.assert_refused(self.box.report(), reason="crashes[0].input is not crashes/<target>/<kind>-<name>")

    # --- links planted by the run ---------------------------------------------------

    def test_a_summary_that_is_a_link_is_not_followed(self):
        run = self.box.out / DIRECTORY
        run.mkdir()
        (run / "summary.json").symlink_to(self.box.secret)
        self.assert_refused(self.box.report(), reason="without following a link")

    def test_a_crash_input_that_is_a_link_is_not_followed(self):
        run = self.box.write_run(with_crash(), files={})
        (run / "crashes/beta").mkdir(parents=True)
        (run / "crashes/beta/crash-0123abcd").symlink_to(self.box.secret)
        self.assert_refused(self.box.report(), reason="without following a link")

    def test_a_crash_directory_that_is_a_link_is_not_followed(self):
        run = self.box.write_run(with_crash(), files={})
        elsewhere = self.box.root / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "crash-0123abcd").write_bytes(self.box.secret.read_bytes())
        (run / "crashes").mkdir()
        (run / "crashes/beta").symlink_to(elsewhere)
        self.assert_refused(self.box.report(), reason="without following a link")

    def test_a_run_directory_that_is_a_link_is_ignored(self):
        real = self.box.root / "real-run"
        real.mkdir()
        (real / "summary.json").write_text(json.dumps(summary()))
        (self.box.out / DIRECTORY).symlink_to(real)
        self.box.report()
        self.assertEqual(self.box.calls(), [])

    # --- posting and settings --------------------------------------------------------

    def test_a_failed_post_is_retried_on_the_next_report(self):
        self.box.write_run(summary(), files={})
        (self.box.fake / "fail-comment").write_text("")
        failed = self.box.report()
        self.assertEqual(failed.returncode, 1)
        (self.box.fake / "fail-comment").unlink()
        retried = self.box.report()
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertTrue((self.box.fake / "posted" / "comment-1.md").exists())

    def test_a_dry_run_calls_no_gh_and_changes_no_state(self):
        self.box.write_run(with_crash())
        result = self.box.report("--dry-run", BOX_NIGHTLY_ISSUE="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.box.calls(), [])
        self.assertIn("would post an issue: fuzz: beta crash at", result.stdout)
        self.assertIn("new issue (dry run, not opened)", result.stdout)
        self.assertFalse((self.box.state / "reported").exists())

    def test_settings_are_checked(self):
        for environment in ({"BOX_NIGHTLY_ISSUE": ""}, {"BOX_NIGHTLY_ISSUE": "7x"}, {"BOX_NIGHTLY_GH_REPO": "o"},
                            {"BOX_NIGHTLY_OUT": "relative"}):
            with self.subTest(**environment):
                self.assertEqual(self.box.report(**environment).returncode, 2)
        self.assertEqual(self.box.report("--now").returncode, 2)
        self.assertEqual(self.box.calls(), [])


# What a summary written by with_crash() holds, none of which a refusal may print.
RUN_CONTENT = (RUN, COMMIT, SIGNATURE, "frame length", "red team", "sandbox.rs")
LATER = "2026-11-03T024100Z"


class PrivateRepositoryTest(unittest.TestCase):
    """#540: the report posts only to the configured repository, and only
    when that repository is private."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.box = Box(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def visibility_calls(self):
        return [call for call in self.box.calls() if call[:2] == ["repo", "view"]]

    def posts(self):
        return [call for call in self.box.calls() if call[:2] in (["issue", "comment"], ["issue", "create"])]

    def assert_nothing_posted(self, result):
        """Criterion 2: no post, no state change, exit 1, and one line that
        names the setting and nothing of the run."""
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.posts(), [], "a report went to a repository that is not private")
        self.assertEqual(sorted(path.name for path in (self.box.fake / "posted").iterdir()), [])
        self.assertEqual(self.box.state_files(), [], "a refused report changed the state")
        named = [line for line in result.stderr.splitlines() if "BOX_NIGHTLY_GH_REPO" in line]
        self.assertEqual(len(named), 1, f"not one line naming the setting: {result.stderr!r}")
        for content in RUN_CONTENT:
            self.assertNotIn(content, result.stderr + result.stdout, "the refusal prints the run's content")

    def known_crash_night(self):
        """A night whose crash a search finds open as #55: before its post
        the report would read and remember it, so a refusal that comes too
        late changes the state."""
        (self.box.fake / "search").write_text("55\n")
        self.box.write_run(with_crash())

    def test_540_a_private_repository_gets_the_report_as_today(self):
        (self.box.fake / "visibility").write_text("PRIVATE")
        self.box.write_run(with_crash())
        result = self.box.report()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.box.creates()), 1)
        self.assertIn(": #91 (new) |", self.box.posted("comment-1.md"))
        self.assertEqual(len(self.visibility_calls()), 1, self.box.calls())

    def test_540_a_repository_that_is_not_private_gets_nothing(self):
        answers = {
            "public": ("visibility", "PUBLIC"),
            "internal": ("visibility", "INTERNAL"),
            "unparsable word": ("visibility-raw", "maybe\n"),
            "empty answer": ("visibility-raw", ""),
            "cut-off JSON": ("visibility-raw", '{"visibility": "PRIVATE"'),
            "private as a substring": ("visibility-raw", "NOT PRIVATE\n"),
            "failing gh": ("visibility-fails", ""),
        }
        for case, (name, content) in answers.items():
            with self.subTest(case):
                self.tearDown()
                self.setUp()
                self.known_crash_night()
                (self.box.fake / name).write_text(content)
                self.assert_nothing_posted(self.box.report())

    def test_540_a_gh_that_hangs_on_the_visibility_gets_nothing_posted(self):
        self.known_crash_night()
        (self.box.fake / "visibility-hangs").write_text("")
        self.assert_nothing_posted(self.box.report_with_timeout(2))

    def test_540_the_missing_summary_notice_is_not_posted_to_a_public_repository(self):
        (self.box.fake / "visibility").write_text("PUBLIC")
        result = self.box.report("--expect-new")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.posts(), [], "the notice went to a public repository")
        self.assertEqual(self.box.state_files(), [])

    def test_540_the_report_after_a_refusal_reports_the_earlier_night_too(self):
        self.box.write_run(summary(), files={})
        (self.box.fake / "visibility").write_text("PUBLIC")
        self.assert_nothing_posted(self.box.report())
        (self.box.fake / "visibility").unlink()
        self.box.write_run(summary(run=LATER), directory=f"{LATER}-{COMMIT[:7]}", files={})
        result = self.box.report()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Run `{RUN}`", self.box.posted("comment-1.md"))
        self.assertIn(f"Run `{LATER}`", self.box.posted("comment-2.md"))

    def test_540_the_visibility_is_read_once_per_report_before_its_first_post(self):
        self.box.write_run(with_crash())
        self.box.write_run(with_crash() | {"run": LATER}, directory=f"{LATER}-{COMMIT[:7]}")
        result = self.box.report()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.box.calls()
        reads = [index for index, call in enumerate(calls) if call[:2] == ["repo", "view"]]
        posts = [index for index, call in enumerate(calls) if call[:2] in (["issue", "comment"], ["issue", "create"])]
        self.assertEqual(len(reads), 1, f"not one visibility read in a report of two nights: {calls}")
        self.assertEqual(len(posts), 3, calls)
        self.assertLess(reads[0], posts[0], f"a post came before the visibility read: {calls}")

    def test_540_every_call_names_the_configured_repository_and_no_other(self):
        (self.box.fake / "search").write_text("55\n")
        (self.box.fake / "state-55").write_text("CLOSED")
        self.box.write_run(with_crash())
        result = self.box.report(BOX_NIGHTLY_GH_REPO="acme/tools")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.box.calls()
        kinds = {tuple(call[:2]) for call in calls}
        for kind in (("repo", "view"), ("issue", "list"), ("issue", "view"), ("issue", "create"), ("issue", "comment")):
            self.assertIn(kind, kinds, f"no gh {' '.join(kind)} call to check: {calls}")
        repository = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
        for call in calls:
            if call[0] == "issue":
                self.assertIn("--repo", call, call)
                self.assertEqual(call[call.index("--repo") + 1], "acme/tools", call)
            # A label's value (`area/tru`) is no repository.
            labels = {index + 1 for index, arg in enumerate(call) if arg == "--label"}
            named = [arg for index, arg in enumerate(call) if repository.fullmatch(arg) and index not in labels]
            self.assertEqual(named, ["acme/tools"], f"a call names another repository, or none: {call}")

    def test_540_an_unset_repository_is_a_setting_error(self):
        self.box.write_run(summary(), files={})
        for value in (None, ""):
            with self.subTest(BOX_NIGHTLY_GH_REPO=value):
                result = self.box.report(BOX_NIGHTLY_GH_REPO=value)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("BOX_NIGHTLY_GH_REPO", result.stderr)
        self.assertEqual(self.box.calls(), [])
        self.assertEqual(self.box.state_files(), [])

    def test_540_a_dry_run_needs_no_repository(self):
        self.box.write_run(with_crash())
        result = self.box.report("--dry-run", BOX_NIGHTLY_ISSUE="", BOX_NIGHTLY_GH_REPO=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("would post an issue: fuzz: beta crash at", result.stdout)
        self.assertEqual(self.box.calls(), [])

    def test_540_the_help_text_gives_no_default_repository(self):
        doc = ast.get_docstring(ast.parse(REPORTER.read_text()))
        self.assertIn("BOX_NIGHTLY_GH_REPO", doc)
        self.assertIn("<owner>/<name>", doc)
        default = re.search(r"default: *[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", doc)
        self.assertIsNone(default, f"the help text gives a default repository: {default and default.group(0)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
