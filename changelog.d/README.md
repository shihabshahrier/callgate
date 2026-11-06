# Changelog fragments

Every pull request that changes `crates/` adds one file here instead of editing `CHANGELOG.md`, so pull requests do not conflict over the changelog. A change confined to a crate's `tests/` (`crates/<crate>/tests/`: integration tests, fixtures, snapshots) needs none, since it changes nothing a user gets (#193). CI checks that the fragment exists and is well formed (`cargo xtask changelog --check`).

## Name

`<issue>-<slug>.md`: the number of the issue the pull request closes or works on, and a few lowercase words joined by `-`. For example `35-append-only-journal.md`.

## Content

One or more sections, each a `###` heading followed by entries:

- Headings: `### Added`, `### Changed`, `### Fixed` or `### Security`, each at most once.
- Entries: lines starting with `- `, written for users of callgate. An entry continues on lines indented by two spaces.
- Blank lines between them; nothing else, and no trailing whitespace.

```markdown
### Added

- The append-only journal (JRN-001, `callgate-journal`): runs, calls, decisions and
  results, hash-chained per run, in memory or SQLite.

### Security

- Redacted call arguments are journaled as keyed MACs, never as plain hashes.
```

A pull request that continues work on the same issue edits that issue's fragment.

## Release

`cargo xtask changelog --release [--date YYYY-MM-DD]` adds a section for the workspace version to `CHANGELOG.md`, with each heading once (in the order above) and the entries of all fragments in issue order, then deletes the fragments. The release steps are in [docs/engineering/release.md](../docs/engineering/release.md).
