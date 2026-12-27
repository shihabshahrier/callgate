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
//! lines (#385, row 1). In it, an
//! error bound by name (`Err(error)`, or a closure's `|error|`) must not be
//! formatted: `{error}`, `{error:?}`, `error.to_string()`, or passed to a
//! format macro (`, error)`). A line that calls `join_error_text` is fine.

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

/// Each place in `source` where a task's error is formatted: its line
/// number, from 1, and what was found.
pub(crate) fn violations(source: &str) -> Vec<(usize, String)> {
    let lines = production(source);
    let handles = handles(&lines);
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if !is_join_site(line, &handles) {
            continue;
        }
        let window = &lines[at..lines.len().min(at + WINDOW)];
        // Each name with the line it is bound on: a use counts from there.
        let bound: Vec<(usize, String)> = window
            .iter()
            .enumerate()
            .flat_map(|(offset, line)| {
                bound_names(line)
                    .into_iter()
                    .map(move |name| (offset, name))
            })
            .collect();
        for (offset, line) in window.iter().enumerate() {
            if line.contains("join_error_text(") {
                continue;
            }
            for (from, name) in &bound {
                if offset < *from {
                    continue;
                }
                if let Some(how) = formatted(line, name) {
                    let entry = (at + offset + 1, format!("`{name}` is shown with {how}"));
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

/// How `line` formats `name`, if it does.
fn formatted(line: &str, name: &str) -> Option<&'static str> {
    if line.contains(&format!("{{{name}}}")) {
        return Some("`{…}`");
    }
    if line.contains(&format!("{{{name}:")) {
        return Some("a format spec");
    }
    if line.contains(&format!("{name}.to_string()")) {
        return Some("`to_string()`");
    }
    for arg in [
        format!(", {name})"),
        format!(", &{name})"),
        format!(", {name},"),
        format!(", &{name},"),
    ] {
        if line.contains(&arg) && line.contains('"') {
            return Some("a format argument");
        }
    }
    None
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
