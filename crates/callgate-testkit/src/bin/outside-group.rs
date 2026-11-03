//! `outside-group <program> [args...]`: starts `program` in a process group
//! of its own, with no stdin or stdout and this process's stderr, and exits
//! without waiting for it.
//!
//! For tests of a server whose child leaves the server's process group
//! (#140): callgate ends a server's group, so that child outlives the
//! server and keeps the server's stderr open. It needs nothing from the
//! machine (no `setsid`, no `perl`), so it runs the same for every user.

use std::process::{Command, ExitCode, Stdio};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        eprintln!("usage: outside-group <program> [args...]");
        return ExitCode::from(2);
    };
    let mut command = Command::new(&program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    match command.spawn() {
        // Not waited for: it is reparented when this process exits.
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "outside-group: cannot start {}: {error}",
                program.to_string_lossy()
            );
            ExitCode::FAILURE
        }
    }
}
