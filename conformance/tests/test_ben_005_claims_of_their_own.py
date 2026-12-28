"""BEN-005, #545: the plan preview and replay are claims of their own (SPEC 3.9).

Since #537, the README states the plan preview and replay as in effect, and
`CLM-02` and `CLM-04` quote them. Neither has a check, and SPEC 3.9 says a
claim is never mapped to the nearest check instead. So each feature is a
claim of its own:
- it has no checks (`checks = []`);
- it quotes, word for word, where the docs specify the feature;
- it says in `untestable` why no check can test it, and where the feature is
  tested instead (the architect's ruling on #545): the plan preview is
  one-sided, since CONF-25's baseline step makes one direct call and a plan
  exists only for a script; replay is a command (`callgate replay`), which
  the suite cannot start.

`CLM-02` and `CLM-04` keep their quotes and their checks. Their notes name
the new claims, where they used to say that no check of this suite tests
the feature.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from callgate_conformance.adapters import Claim, Manifest

SUITE = Path(__file__).resolve().parents[1]
REPO = SUITE.parent
ADAPTER = SUITE / "adapters" / "callgate"
BLOB = "https://github.com/shihabshahrier/callgate/blob/main/"

# Where the docs specify each feature: (file, heading line). #545,
# criterion 1.
PLAN_PREVIEW = [("docs/architecture/gate.md", "## Plan preview")]
REPLAY = [
    ("docs/architecture/data.md", "### Replay (JRN-005)"),
    ("docs/reference/cli.md", "## `callgate replay <RUN> [--config <FILE>] [--json]`"),
]

# The statement the issue names for the plan preview: a script with an
# `ask` gets one approval request listing every site and its verdict.
PREVIEW_STATEMENT = "one approval request listing every site and its verdict"


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _slug(heading: str) -> str:
    """GitHub's anchor for a Markdown heading line."""
    text = heading.lstrip("#").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _section(path: str, heading: str) -> str:
    """The text of `path` from the line `heading` to the next heading of
    the same level or higher."""
    lines = (REPO / path).read_text(encoding="utf-8").splitlines()
    start = lines.index(heading)
    level = len(heading) - len(heading.lstrip("#"))
    end = len(lines)
    for at in range(start + 1, len(lines)):
        match = re.match(r"(#+) ", lines[at])
        if match and len(match.group(1)) <= level:
            end = at
            break
    return "\n".join(lines[start:end])


def _claims_of(sections: list[tuple[str, str]], loaded: Manifest) -> list[Claim]:
    """The claims whose URL cites one of `sections`, by its file and its
    heading's anchor, and whose quote is word for word in that section."""
    found = []
    for claim in loaded.claims:
        path, _, anchor = claim.url.removeprefix(BLOB).partition("#")
        for file, heading in sections:
            if (
                claim.url.startswith(BLOB)
                and path == file
                and anchor == _slug(heading)
                and _collapse(claim.quote) in _collapse(_section(file, heading))
            ):
                found.append(claim)
    return found


def _untestable(claim: Claim, loaded: Manifest) -> str:
    """SPEC 3.9 for a claim no check can test: no check, no sub-check, and
    a reason, which the report lists (the ruling on #545). The reason."""
    assert claim.checks == [], (claim.id, "mapped to a check", claim.checks)
    subchecks = [s.claim for s in loaded.subchecks if s.claim == claim.id]
    assert not subchecks, (claim.id, "has a sub-check")
    reason = (claim.untestable or "").strip()
    assert reason, (claim.id, "no untestable reason")
    return reason


def test_ben_005_the_plan_preview_is_a_claim_of_its_own() -> None:
    loaded = Manifest.load(ADAPTER)
    claims = [
        c for c in _claims_of(PLAN_PREVIEW, loaded) if PREVIEW_STATEMENT in _collapse(c.quote)
    ]
    assert len(claims) == 1, (
        "one claim quoting gate.md's 'Plan preview' section, with its statement "
        f"{PREVIEW_STATEMENT!r}",
        [c.id for c in claims],
    )
    reason = _untestable(claims[0], loaded)
    # One-sided: CONF-25's baseline step makes one direct call, and a plan
    # exists only for a script. Tested instead by APP-001's tests.
    assert "baseline" in reason.lower(), (claims[0].id, "names no baseline step", reason)
    assert "APP-001" in reason, (claims[0].id, "names no requirement that tests it", reason)


def test_ben_005_replay_is_a_claim_of_its_own() -> None:
    loaded = Manifest.load(ADAPTER)
    claims = [c for c in _claims_of(REPLAY, loaded) if "replay" in c.quote.lower()]
    assert len(claims) == 1, (
        "one claim quoting data.md's 'Replay (JRN-005)' or cli.md's `callgate replay`",
        [c.id for c in claims],
    )
    reason = _untestable(claims[0], loaded)
    # A command run after a run, which the suite cannot start. Tested
    # instead by JRN-005's tests.
    assert "callgate replay" in reason, (claims[0].id, "names no command", reason)
    assert "JRN-005" in reason, (claims[0].id, "names no requirement that tests it", reason)


def test_ben_005_clm_02_and_clm_04_name_the_claims_that_test_what_they_quote() -> None:
    """#545, criterion 4: the two README claims keep their quotes and their
    checks, and their notes name the new claims instead of saying that no
    check tests the feature."""
    loaded = Manifest.load(ADAPTER)
    claims = {c.id: c for c in loaded.claims}
    notes = {
        entry["id"]: entry.get("note", "")
        for entry in tomllib.loads((ADAPTER / "adapter.toml").read_text(encoding="utf-8"))["claims"]
    }
    (preview,) = [
        c for c in _claims_of(PLAN_PREVIEW, loaded) if PREVIEW_STATEMENT in _collapse(c.quote)
    ]
    (replay,) = [c for c in _claims_of(REPLAY, loaded) if "replay" in c.quote.lower()]
    for readme, phrase, checks, own in [
        (
            "CLM-02",
            "one plan preview per script",
            ["CONF-04", "CONF-05", "CONF-29", "CONF-31"],
            preview,
        ),
        ("CLM-04", "replay of a recorded run", ["CONF-08", "CONF-31"], replay),
    ]:
        assert phrase in claims[readme].quote, readme
        assert claims[readme].checks == checks, readme
        note = notes[readme]
        assert "No check of this suite tests" not in note, (readme, note)
        assert re.search(rf"\b{re.escape(own.id)}\b", note), (readme, own.id, note)
