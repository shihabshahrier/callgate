//! `cargo xtask join-errors`: no `JoinError` is shown as text but through
//! `callgate_proto::join_error_text` (#43). A `JoinError`'s `Display` and
//! `Debug` carry a panicked task's payload, which may hold a secret, and the
//! panic hook never sees that copy.
//!
//! A source scan of the workspace's production code (`crates/*/src`, test
//! modules left out). Each place a task's result is had (a `JoinError`
//! named, `join_next().await`, `join_all().await`, `spawn_blocking(`,
//! rmcp's `RunningService::waiting()`, `cancel()` or `close_with_timeout(`
//! awaited, or `.await` on a `JoinHandle` or on one of those calls' futures
//! held by name, also selected as `&mut name`) opens a window of the next
//! lines (#385, row 1). In it, an error bound by name (`Err(error)`,
//! `if let Err(error)`, `let Err(error) = … else`, or a closure's
//! `|error|`) may appear only as `error.is_panic()` or
//! `error.is_cancelled()` (the architect's ruling on #385, 8110856260):
//! every other use is found, whatever surrounds it (a format string, a
//! `tracing` field, a call that takes it, a `return`). A binding never used
//! (`_`, `_name`) is fine.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Lines after a place a task's result is had that are looked at.
const WINDOW: usize = 10;

pub fn check(root: &Path) -> ExitCode {
    let mut files = Vec::new();
    let crates = root.join("crates");
    let Ok(entries) = std::fs::read_dir(&crates) else {
        eprintln!("join-errors: cannot read {}", crates.display());
        return ExitCode::FAILURE;
    };
    for entry in entries.flatten() {
        collect(&entry.path().join("src"), &mut files);
    }
    files.sort();
    let mut found = Vec::new();
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            eprintln!("join-errors: cannot read {}", file.display());
            return ExitCode::FAILURE;
        };
        let shown = file
            .strip_prefix(root)
            .unwrap_or(file)
            .display()
            .to_string();
        for (line, what) in violations(&text) {
            found.push(format!("{shown}:{line}: {what}"));
        }
    }
    if found.is_empty() {
        println!(
            "join-errors: no JoinError is shown but through join_error_text ({} files)",
            files.len()
        );
        return ExitCode::SUCCESS;
    }
    for line in &found {
        eprintln!("{line}");
    }
    eprintln!(
        "join-errors: a JoinError's text carries a panicked task's payload; show it with \
         `callgate_proto::join_error_text(error.is_panic())`"
    );
    ExitCode::FAILURE
}

/// The `.rs` files under `dir`.
fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, files);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
}

/// Each place in `source` where a task's error is used but through
/// `is_panic()` or `is_cancelled()`: its line
/// number, from 1, and what was found.
pub(crate) fn violations(source: &str) -> Vec<(usize, String)> {
    let lines = production(source);
    let handles = handles(&lines);
    // The names that hold a join's result anywhere in the file, so that a
    // result given a name on a `select!` arm is known a window later.
    let joined: Vec<String> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| is_join_site(line, &handles))
        .flat_map(|(at, _)| result_names_at(&lines, at))
        .collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if !is_join_site(line, &handles) {
            continue;
        }
        let window = &lines[at..lines.len().min(at + WINDOW)];
        // Only names bound to this join's error count (the ruling on #385,
        // 8110856260): an `Err(name)` on a line that joins or names the
        // join's result, an arm of a `match` on one, or a closure in the
        // join's own statement. Each with the line it is bound on: a use
        // counts from there.
        let mut results: Vec<String> = joined.clone();
        let mut bound: Vec<(usize, String)> = Vec::new();
        let mut matched_join = false;
        let mut chain = true;
        for (offset, line) in window.iter().enumerate() {
            let trimmed = line.trim_start();
            let joins = offset == 0 || is_join_site(line, &handles) || mentions(line, &results);
            if joins {
                results.extend(result_names_at(&lines, at + offset));
            }
            if trimmed.starts_with("match ") || line.contains("= match ") {
                matched_join = joins;
            }
            for name in bound_names(line) {
                let arm = is_arm(line, &name);
                if joins || chain || (arm && matched_join) {
                    bound.push((offset, name));
                }
            }
            // The join's statement goes on, a closure's body and the method
            // chain after it included, until a line ends it.
            if line.trim_end().ends_with(';') {
                chain = false;
            }
        }
        for (offset, line) in window.iter().enumerate() {
            for (from, name) in &bound {
                if offset < *from {
                    continue;
                }
                if used_otherwise(line, name) {
                    let entry = (
                        at + offset + 1,
                        format!(
                            "`{name}` is used other than as `{name}.is_panic()` or `{name}.is_cancelled()`"
                        ),
                    );
                    if !found.contains(&entry) {
                        found.push(entry);
                    }
                }
            }
        }
    }
    found
}

/// The lines before the file's test module.
fn production(source: &str) -> Vec<&str> {
    let lines: Vec<&str> = source.lines().collect();
    for (at, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]"
            && lines[at + 1..]
                .iter()
                .find(|next| !next.trim().is_empty())
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            return lines[..at].to_vec();
        }
    }
    lines
}

/// The calls of rmcp's `RunningService` whose future gives a task's
/// `JoinError` (rmcp 3.9: `waiting`, `close`, `close_with_timeout`,
/// `cancel`). `close()` is left out: the workspace calls no rmcp `close`,
/// and a store's or a connection's `close().await` is no task's (#385).
const RMCP_JOINS: [&str; 3] = [".waiting()", ".cancel()", ".close_with_timeout("];

/// Names that hold a `JoinHandle`: declared with the type, set from a
/// spawn, or set from one of [`RMCP_JOINS`] (`let waiting =
/// running.waiting();`, #385).
fn handles(lines: &[&str]) -> Vec<String> {
    let mut names = Vec::new();
    for line in lines {
        let line = line.trim();
        if let Some(at) = line
            .find(": JoinHandle<")
            .or_else(|| line.find(": tokio::task::JoinHandle<"))
        {
            names.extend(last_ident(&line[..at]));
        }
        if let Some(rest) = line.strip_prefix("let ")
            && let Some((name, value)) = rest.split_once('=')
            && [
                "tokio::spawn(",
                "tokio::task::spawn(",
                "spawn_blocking(",
                "tokio::task::spawn_blocking(",
            ]
            .iter()
            .any(|spawn| value.trim_start().starts_with(spawn))
        {
            names.extend(last_ident(name.trim().trim_start_matches("mut ")));
        }
        if let Some(rest) = line.strip_prefix("let ")
            && let Some((name, value)) = rest.split_once('=')
            && RMCP_JOINS
                .iter()
                .any(|call| value.trim_end().trim_end_matches(';').ends_with(call))
        {
            names.extend(last_ident(name.trim().trim_start_matches("mut ")));
        }
    }
    names
}

fn is_join_site(line: &str, handles: &[String]) -> bool {
    line.contains("JoinError")
        || line.contains("join_next().await")
        || line.contains("join_all().await")
        || line.contains("spawn_blocking(")
        || RMCP_JOINS.iter().any(|call| {
            line.contains(&format!("{call}.await")) || call.ends_with('(') && line.contains(call)
        })
        || handles.iter().any(|name| {
            line.contains(&format!("{name}.await")) || line.contains(&format!("&mut {name}"))
        })
}

/// The names `line` binds an error to: `Err(name)` and `|name|`. An
/// `Ok(Err(name))` is the task's own error, not its `JoinError`.
fn bound_names(line: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find("Err(") {
        let inner = rest[..at].trim_end().ends_with("Ok(");
        rest = &rest[at + 4..];
        if let Some(end) = rest.find(')') {
            let name = rest[..end].trim();
            if is_ident(name) && !inner {
                names.push(name.to_owned());
            }
        }
    }
    let mut rest = line;
    while let Some(at) = rest.find('|') {
        rest = &rest[at + 1..];
        let Some(end) = rest.find('|') else {
            break;
        };
        let name = rest[..end].trim();
        if is_ident(name) {
            names.push(name.to_owned());
        }
        rest = &rest[end + 1..];
    }
    names.retain(|name| !name.starts_with('_'));
    names
}

/// Whether `line` uses `name`, a join's error, other than as
/// `name.is_panic()` or `name.is_cancelled()` (the architect's ruling on
/// #385, 8110856260): a whitelist, since a list of the ways to print a value
/// always lacks one. Its binding (`Err(name)` as a pattern, `|name|`) is no
/// use, and neither is another value's field of that name (`.name`).
fn used_otherwise(line: &str, name: &str) -> bool {
    let mut rest = line.to_owned();
    for allowed in [
        format!("{name}.is_panic()"),
        format!("{name}.is_cancelled()"),
        format!("|{name}|"),
    ] {
        rest = rest.replace(&allowed, "");
    }
    if is_arm(&rest, name) {
        rest = rest.replacen(&format!("Err({name})"), "", 1);
    }
    word_at(&rest, name)
}

/// The names `line`, which joins, gives the join's result to: `let name =`,
/// `Some(name) =`, a `select!` arm's `name = &mut`, and a parameter of a
/// function that takes a `JoinError` (`name: Result<…, JoinError>`).
fn result_names(line: &str) -> Vec<String> {
    let mut names = Vec::new();
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("let ")
        && let Some((name, _)) = rest.split_once('=')
    {
        names.extend(last_ident(name.trim().trim_start_matches("mut ")));
    }
    if let Some(at) = line.find("Some(")
        && let Some(end) = line[at + 5..].find(')')
        && line[at + 5 + end..]
            .trim_start_matches(')')
            .trim_start()
            .starts_with('=')
    {
        let name = line[at + 5..at + 5 + end].trim();
        if is_ident(name) {
            names.push(name.to_owned());
        }
    }
    if let Some(at) = trimmed.find(" = &mut ") {
        names.extend(last_ident(&trimmed[..at]));
    }
    if line.contains("JoinError") {
        let mut rest = line;
        while let Some(at) = rest.find(':') {
            if !rest[at..].starts_with("::") {
                names.extend(last_ident(&rest[..at]));
            }
            rest = rest[at + 1..].trim_start_matches(':');
        }
    }
    names.retain(|name| is_ident(name) && name != "mut");
    names
}

/// [`result_names`] of `lines[at]`, but none for a `let` whose statement
/// ends with `?`: that `?` took the `JoinError` off, so the name holds the
/// task's own output (#385, on #562's fix for the secrets backend's open).
fn result_names_at(lines: &[&str], at: usize) -> Vec<String> {
    let line = lines[at];
    let ends_with_try = lines[at..]
        .iter()
        .find(|line| line.trim_end().ends_with(';'))
        .is_some_and(|end| end.trim_end().ends_with("?;"));
    if line.trim_start().starts_with("let ") && ends_with_try {
        return Vec::new();
    }
    result_names(line)
}

/// Whether `line` names any of `names` as a whole word.
fn mentions(line: &str, names: &[String]) -> bool {
    names.iter().any(|name| word_at(line, name))
}

/// Whether `name` stands in `line` as a whole word, not another value's
/// field (`.name`).
fn word_at(line: &str, name: &str) -> bool {
    let bytes = line.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(found) = line[from..].find(name) {
        let start = from + found;
        let end = start + name.len();
        let before = start.checked_sub(1).map(|i| bytes[i]);
        if !before.is_some_and(|b| ident(b) || b == b'.')
            && !bytes.get(end).is_some_and(|b| ident(*b))
        {
            return true;
        }
        from = end;
    }
    false
}

/// Whether `Err(name)` in `line` is a pattern: followed by `=>`, `=` (not
/// `==`), `if` (a guard), `|` (an or-pattern) or `else`.
fn is_arm(line: &str, name: &str) -> bool {
    let pattern = format!("Err({name})");
    line.match_indices(&pattern).any(|(at, _)| {
        let after = line[at + pattern.len()..].trim_start();
        after.starts_with("=>")
            || (after.starts_with('=') && !after.starts_with("=="))
            || after.starts_with("if ")
            || after.starts_with('|')
            || after.starts_with("else")
    })
}

fn is_ident(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The last identifier of `text` (`self.task` gives `task`).
fn last_ident(text: &str) -> Option<String> {
    let name = text
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()?;
    is_ident(name).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::violations;

    fn lines(found: &[(usize, String)]) -> Vec<usize> {
        found.iter().map(|(line, _)| *line).collect()
    }

    #[test]
    fn crd_003_a_formatted_join_error_is_found() {
        let source = r#"
fn start() {
    while let Some(started) = starting.join_next().await {
        let worker = started.map_err(|e| Error(format!("start task: {e}")))??;
    }
}
struct Server { task: JoinHandle<io::Result<()>> }
fn stop(self) {
    match self.task.await {
        Ok(()) => {}
        Err(error) => log(format!("task: {error:?}")),
    }
}
fn other(ended: Result<(), tokio::task::JoinError>) -> String {
    match ended {
        Err(why) => why.to_string(),
        Ok(()) => format!("{}", "fine"),
    }
}
fn blocking() {
    let handle = tokio::task::spawn_blocking(work);
    if let Err(oops) = handle.await {
        tracing::warn!("{}", oops);
    }
}
"#;
        assert_eq!(lines(&violations(source)), [4, 11, 16, 23]);
    }

    /// #385, row 1: rmcp's `RunningService::waiting()` and `cancel()` give
    /// a task's `JoinError` too. `front.rs` had one from `waiting()` and
    /// formatted it through `map_err` some lines later, out of every window
    /// the guard opened, so the stdio session's panic payload reached
    /// stderr unredacted.
    #[test]
    fn crd_003_a_join_error_from_rmcps_waiting_or_cancel_is_found() {
        let source = r#"
fn stdio(running: RunningService<RoleServer, Front>) -> Result<(), FrontEndError> {
    let waiting = running.waiting();
    tokio::pin!(waiting);
    let ended = tokio::select! {
        ended = &mut waiting => ended,
        () = &mut stop => {
            cancel.cancel();
            waiting.await
        }
        () = left.cancelled() => {
            cancel.cancel();
            waiting.await
        }
    };
    ended.map_err(|error| FrontEndError(format!("stdio session: {error}")))?;
    Ok(())
}
fn stop(running: RunningService<RoleClient, ()>) {
    if let Err(why) = running.cancel().await {
        log(format!("the session's task: {why}"));
    }
}
"#;
        assert_eq!(lines(&violations(source)), [16, 21]);
    }

    /// The architect's ruling on #385 (8110856260): a name bound to a
    /// join's error may appear only as `name.is_panic()` or
    /// `name.is_cancelled()`. Every other use is found, whatever surrounds
    /// it: a `tracing` field with `%`, `?` or neither, a call that takes it,
    /// a `return`. The two on `main` at `7ffa13e6` are the first two here.
    #[test]
    fn crd_003_a_join_error_is_used_only_through_is_panic_or_is_cancelled() {
        let source = r#"
fn plan(run_id: &str) {
    match tokio::task::spawn_blocking(extract).await {
        Ok(plan) => keep(plan),
        Err(error) => tracing::error!(run_id, error = %error, "a script's plan could not be extracted"),
    }
}
fn request() {
    let built = tokio::spawn(build);
    if let Err(error) = built.await {
        tracing::error!(error = %error, "a plan's approval request could not be built");
    }
}
fn bare(handle: JoinHandle<()>) {
    if let Err(error) = handle.await {
        tracing::warn!(error, "a task ended");
    }
}
fn helper(handle: JoinHandle<()>) {
    if let Err(error) = handle.await {
        report(&error);
    }
}
fn returned(handle: JoinHandle<()>) -> Result<(), tokio::task::JoinError> {
    let Err(error) = handle.await else {
        return Ok(());
    };
    return Err(error);
}
fn allowed(handle: JoinHandle<()>) {
    match handle.await {
        Err(error) if error.is_cancelled() => {}
        Err(error) => log(join_error_text(error.is_panic())),
        Err(_) | Ok(()) => {}
    }
    let _ = handle.await.map_err(|_unused| ());
}
"#;
        assert_eq!(lines(&violations(source)), [5, 11, 16, 21, 28]);
    }

    #[test]
    fn crd_003_a_binding_ended_by_a_question_mark_holds_the_tasks_output() {
        // #385, on the merge of #562's fix into this branch: a `let` whose
        // statement ends with `?` binds the task's own output, since the `?`
        // took the `JoinError` off, so a later `map_err` on it is no use of
        // a join's error. The same binding with no `?` still holds the
        // join's result, and its error is still found. (The guard keeps the
        // names of join results for the whole file, so the second function
        // binds another name.)
        let source = r#"
fn open() -> Result<Store, ServeError> {
    let opened = tokio::task::spawn_blocking(move || store_of(&settings))
        .await
        .map_err(|joined| {
            ServeError(format!("failed: {}", join_error_text(joined.is_panic())))
        })?;
    let store = opened.map_err(|failed| backend_failed(&backend, &failed))?;
    Ok(store)
}
fn kept() -> String {
    let waited = tokio::task::spawn_blocking(move || store_of(&settings))
        .await;
    waited.map_err(|failed| failed.to_string()).err().unwrap_or_default()
}
"#;
        assert_eq!(lines(&violations(source)), [14]);
    }

    #[test]
    fn crd_003_the_helper_an_ignored_error_and_tests_pass() {
        let source = r#"
fn start() {
    while let Some(started) = starting.join_next().await {
        let worker = started
            .map_err(|e| Error(format!("start task: {}", join_error_text(e.is_panic()))))??;
    }
    tokio::task::spawn_blocking(call).await.map_err(|_| Error::new("stopped"))?;
    while let Some(joined) = set.join_next().await {
        if let Ok(answer) = joined {
            keep(answer);
        }
    }
    let done = handle.await.expect("the task");
    match server.await {
        Ok(Err(io)) => log(format!("the task failed: {io}")),
        Ok(Ok(())) => {}
        Err(error) => log(format!("{}", join_error_text(error.is_panic()))),
    }
}
struct Server { server: JoinHandle<io::Result<()>> }

#[cfg(test)]
mod tests {
    fn t() {
        let error = task.await.unwrap_err();
        assert!(format!("{error}").contains("panicked"));
    }
}
"#;
        assert_eq!(violations(source), []);
    }
}
