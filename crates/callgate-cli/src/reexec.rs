//! A command that starts downstream servers or a script's worker (`serve`,
//! `doctor`, `tools`, `replay`) keeps no `env`-backend secret in its
//! exec-time environment (CRD-002).
//! Any process of the same user, a downstream server among them, can read
//! another's environment as it was at exec: on Linux from
//! `/proc/<pid>/environ` (#312), on macOS through `KERN_PROCARGS2` (#111).
//! `unsetenv` changes neither. So when such a command starts with
//! `CALLGATE_SECRET_*` variables set, it re-execs itself once, before it
//! starts any worker or server:
//!
//! 1. It writes the variables to a pipe and closes the write end.
//! 2. It clears `CLOEXEC` on the read end only, and execs its own binary
//!    with the same arguments, the same environment minus those variables,
//!    and [`HANDOFF_VAR`] naming the read end (no secret in it).
//! 3. The new image reads the variables from that descriptor, closes it,
//!    and hands them to the `env` backend
//!    ([`callgate::secrets::hand_over_env_secrets`]).
//!
//! 4. On Linux it reads `/proc/self/environ`, what other processes see,
//!    and refuses to go on if a `CALLGATE_SECRET_*` is still there.
//!
//! [`HANDOFF_VAR`] also stops a second re-exec. If anything fails, the
//! command refuses to start: it never goes on with secrets in its
//! environment. A worker's sandbox refuses the read on Linux (Landlock and
//! seccomp), but a downstream server runs unconfined, so the scrub runs on
//! every unix.

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};

use callgate::secrets::ENV_PREFIX;

/// The variable that names the descriptor the secrets arrive on.
pub(crate) const HANDOFF_VAR: &str = "CALLGATE_SERVE_SECRETS_FD";

/// Most bytes handed over: what a pipe takes without a reader, so writing
/// before the exec never blocks.
const MAX_HANDOFF_BYTES: usize = 16 * 1024;

/// What [`without_env_secrets`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scrub {
    /// No `CALLGATE_SECRET_*` was set: nothing to keep out.
    NoneSet,
    /// This many variables crossed a re-exec, and the exec-time
    /// environment holds no `CALLGATE_SECRET_*`. A prefixed variable the
    /// backend could not read (not UTF-8) is left out, and not counted.
    HandedOver(usize),
}

impl Scrub {
    /// `none_set` or `scrubbed`, as `doctor --json` reports it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Scrub::NoneSet => "none_set",
            Scrub::HandedOver(_) => "scrubbed",
        }
    }
}

/// Re-execs the command without its `CALLGATE_SECRET_*` variables when any
/// is set, or takes over the ones a re-exec handed it. On success of a
/// re-exec this does not return.
pub(crate) fn without_env_secrets() -> Result<Scrub, String> {
    if let Some(fd) = std::env::var_os(HANDOFF_VAR) {
        let vars = receive(&fd)?;
        let count = vars.len();
        if !callgate::secrets::hand_over_env_secrets(vars) {
            return Err("the env-backend secrets were handed over twice".into());
        }
        let left = exec_time_secret_names()?;
        if !left.is_empty() {
            return Err(format!(
                "its exec-time environment still names {} after the re-exec",
                left.join(", ")
            ));
        }
        return Ok(Scrub::HandedOver(count));
    }
    // Any prefixed variable, UTF-8 or not, means a re-exec (#314 review,
    // G1): none may stay in the exec-time environment, though only the
    // UTF-8 ones are handed over.
    if !std::env::vars_os().any(|(name, _)| prefixed(&name)) {
        return Ok(Scrub::NoneSet);
    }
    let (secrets, rest) = split(std::env::vars_os());
    let read = send(&secrets)?;
    let exe = std::env::current_exe()
        .map_err(|error| format!("cannot find callgate's own executable to re-exec: {error}"))?;
    let error = exec(&exe, std::env::args_os().skip(1), rest, &read);
    Err(format!(
        "cannot re-exec without the env-backend secrets: {error}"
    ))
}

/// The `CALLGATE_SECRET_*` names in this process's exec-time environment:
/// on Linux, `/proc/self/environ`, as any process of the same user reads
/// it; elsewhere the environment as it is, which after an exec with no
/// change since is the same.
fn exec_time_secret_names() -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    let names: Vec<String> = std::fs::read("/proc/self/environ")
        .map_err(|error| format!("cannot read /proc/self/environ: {error}"))?
        .split(|byte| *byte == 0)
        .filter_map(|entry| {
            let name = entry.split(|byte| *byte == b'=').next()?;
            name.starts_with(ENV_PREFIX.as_bytes())
                .then(|| String::from_utf8_lossy(name).into_owned())
        })
        .collect();
    #[cfg(not(target_os = "linux"))]
    let names: Vec<String> = std::env::vars_os()
        .filter_map(|(name, _)| {
            let name = name.to_string_lossy();
            name.starts_with(ENV_PREFIX).then(|| name.into_owned())
        })
        .collect();
    Ok(names)
}

/// Variables as the `env` backend reads them: UTF-8 names and values.
type Secrets = Vec<(String, String)>;

/// Variables as the process has them.
type Environment = Vec<(OsString, OsString)>;

/// Whether `name` starts with `CALLGATE_SECRET_`, by its bytes, so a name
/// that is not UTF-8 counts too (#314 review, G1).
fn prefixed(name: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    name.as_bytes().starts_with(ENV_PREFIX.as_bytes())
}

/// The `CALLGATE_SECRET_*` variables (UTF-8 only, as the `env` backend
/// reads them), and every variable whose name does not start with the
/// prefix. A prefixed variable whose name or value is not UTF-8 is left out
/// of both: the backend could not read it, and it must not stay in the
/// environment.
fn split(vars: impl IntoIterator<Item = (OsString, OsString)>) -> (Secrets, Environment) {
    let mut secrets = Vec::new();
    let mut rest = Vec::new();
    for (key, value) in vars {
        if !prefixed(&key) {
            rest.push((key, value));
            continue;
        }
        if let (Some(key), Some(value)) = (key.to_str(), value.to_str()) {
            secrets.push((key.to_owned(), value.to_owned()));
        }
    }
    (secrets, rest)
}

/// A pipe holding `secrets`, its write end closed; the read end, which an
/// exec keeps.
fn send(secrets: &[(String, String)]) -> Result<OwnedFd, String> {
    let payload = serde_json::to_vec(secrets).map_err(|error| error.to_string())?;
    if payload.len() > MAX_HANDOFF_BYTES {
        return Err(format!(
            "the env-backend secrets take more than {} KiB together; keep them in the keychain \
             backend instead",
            MAX_HANDOFF_BYTES / 1024
        ));
    }
    let (read, write) =
        nix::unistd::pipe().map_err(|error| format!("cannot make a pipe: {error}"))?;
    // Only the read end crosses the exec.
    nix::fcntl::fcntl(
        &write,
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
    )
    .map_err(|error| format!("cannot mark the pipe close-on-exec: {error}"))?;
    nix::fcntl::fcntl(
        &read,
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
    )
    .map_err(|error| format!("cannot keep the pipe across the exec: {error}"))?;
    let mut write = std::fs::File::from(write);
    write
        .write_all(&payload)
        .map_err(|error| format!("cannot write to the pipe: {error}"))?;
    drop(write);
    Ok(read)
}

/// Execs `exe` with `args` and exactly `env`, plus [`HANDOFF_VAR`] naming
/// `read`. Returns only if the exec failed.
fn exec(
    exe: &std::path::Path,
    args: impl IntoIterator<Item = OsString>,
    env: Environment,
    read: &OwnedFd,
) -> std::io::Error {
    use std::os::unix::process::CommandExt as _;

    std::process::Command::new(exe)
        .args(args)
        .env_clear()
        .envs(env)
        .env(HANDOFF_VAR, read.as_raw_fd().to_string())
        .exec()
}

/// The secrets on the descriptor `fd` names, which is then closed.
fn receive(fd: &OsStr) -> Result<Secrets, String> {
    let number: RawFd = fd
        .to_str()
        .and_then(|fd| fd.parse().ok())
        .filter(|fd| *fd > 2)
        .ok_or_else(|| format!("{HANDOFF_VAR} does not name a descriptor"))?;
    // `/dev/fd/<n>` opens a duplicate of descriptor `n`, with no unsafe code.
    let mut payload = Vec::new();
    let read = std::fs::File::open(format!("/dev/fd/{number}")).and_then(|file| {
        file.take(u64::try_from(MAX_HANDOFF_BYTES).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut payload)
    });
    // The original goes either way, so no child inherits it.
    let closed = nix::unistd::close(number);
    read.map_err(|error| format!("cannot read the handed-over secrets: {error}"))?;
    closed.map_err(|error| format!("cannot close the handed-over descriptor: {error}"))?;
    if payload.len() > MAX_HANDOFF_BYTES {
        return Err("the handed-over secrets are larger than any hand-over".into());
    }
    serde_json::from_slice(&payload)
        .map_err(|error| format!("the handed-over secrets do not parse: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crd_002_only_secret_variables_are_handed_over() {
        let vars = [
            ("CALLGATE_SECRET_A", "tok-CANARY-a"),
            ("PATH", "/bin"),
            ("CALLGATE_CONFIG", "x.toml"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let (secrets, rest) = split(vars);
        assert_eq!(
            secrets,
            [("CALLGATE_SECRET_A".to_owned(), "tok-CANARY-a".to_owned())]
        );
        let names: Vec<&OsStr> = rest.iter().map(|(k, _)| k.as_os_str()).collect();
        assert_eq!(names, ["PATH", "CALLGATE_CONFIG"]);
    }

    #[test]
    fn crd_002_a_secret_variable_that_is_not_utf8_is_left_out_of_the_environment() {
        use std::os::unix::ffi::OsStringExt as _;

        // #314 review, G1: a prefixed name or value that is not UTF-8 is
        // neither handed over nor kept, and counts as a secret variable.
        let latin = OsString::from_vec(b"CALLGATE_SECRET_\xff".to_vec());
        assert!(prefixed(&latin));
        assert!(!prefixed(OsStr::new("CALLGATE_SECRETS")));
        let vars = [
            (
                OsString::from("CALLGATE_SECRET_LATIN"),
                OsString::from_vec(b"caf\xe9-CANARY".to_vec()),
            ),
            (latin, OsString::from("tok-CANARY-b")),
            (OsString::from("PATH"), OsString::from("/bin")),
        ];
        let (secrets, rest) = split(vars);
        assert!(secrets.is_empty());
        let names: Vec<&OsStr> = rest.iter().map(|(k, _)| k.as_os_str()).collect();
        assert_eq!(names, ["PATH"]);
    }

    #[test]
    fn crd_002_secrets_cross_a_pipe_and_its_descriptor_is_closed() {
        let secrets = vec![
            (
                "CALLGATE_SECRET_A".to_owned(),
                "tok-CANARY-a\nline=2".to_owned(),
            ),
            ("CALLGATE_SECRET_B".to_owned(), "b".to_owned()),
        ];
        let read = send(&secrets).expect("sent");
        // As the new image finds it: a number in the environment, the
        // descriptor no longer owned by anything.
        let number = std::os::fd::IntoRawFd::into_raw_fd(read);
        let received = receive(OsStr::new(&number.to_string())).expect("received");
        assert_eq!(received, secrets);
        assert!(
            std::fs::File::open(format!("/dev/fd/{number}")).is_err(),
            "descriptor {number} is still open"
        );
    }

    #[test]
    fn crd_002_a_bad_handoff_refuses_to_start() {
        for fd in ["", "x", "1", "-4"] {
            assert!(receive(OsStr::new(fd)).is_err(), "{fd:?}");
        }
        let big = vec![(
            "CALLGATE_SECRET_A".to_owned(),
            "a".repeat(MAX_HANDOFF_BYTES),
        )];
        assert!(send(&big).expect_err("too big").contains("keychain"));
    }
}
