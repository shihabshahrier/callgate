//! `refuse-sockets <family>=<errno>... -- <program> [args...]`: becomes
//! `program` under a seccomp filter that answers `socket` for each named
//! family with that errno and allows everything else, as a container's
//! filter does.
//!
//! For tests of what callgate does where something outside it refuses a
//! family of sockets (#620). Linux only: elsewhere it is a usage error.
//! `errno` is a number; `family` is `af_alg`, `netlink`, `packet` or `vsock`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::os::unix::process::CommandExt as _;

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let split = args.iter().position(|arg| arg == "--");
    let (Some(refusals), Some(program)) = (
        split.and_then(|at| {
            args[..at]
                .iter()
                .map(|arg| refusal(arg.to_str()?))
                .collect()
        }),
        split.and_then(|at| args.get(at + 1)),
    ) else {
        eprintln!("usage: refuse-sockets <family>=<errno>... -- <program> [args...]");
        return ExitCode::from(2);
    };
    let refusals: Vec<(u64, u32)> = refusals;
    for (family, errno) in refusals {
        if let Err(error) = refuse(family, errno) {
            eprintln!("refuse-sockets: {error}");
            return ExitCode::FAILURE;
        }
    }
    let error = std::process::Command::new(program)
        .args(&args[split.map_or(args.len(), |at| at + 2)..])
        .exec();
    eprintln!("refuse-sockets: cannot start the program: {error}");
    ExitCode::FAILURE
}

/// `<family>=<errno>`: the family's number and the errno.
#[cfg(target_os = "linux")]
fn refusal(arg: &str) -> Option<(u64, u32)> {
    let (family, errno) = arg.split_once('=')?;
    let family = match family {
        "af_alg" => libc::AF_ALG,
        "netlink" => libc::AF_NETLINK,
        "packet" => libc::AF_PACKET,
        "vsock" => libc::AF_VSOCK,
        _ => return None,
    };
    Some((u64::try_from(family).ok()?, errno.parse().ok()?))
}

/// One filter for one family: a filter has one errno for all it refuses.
#[cfg(target_os = "linux")]
fn refuse(family: u64, errno: u32) -> Result<(), Box<dyn std::error::Error>> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    let is_family = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, family)?;
    let filter = SeccompFilter::new(
        [(libc::SYS_socket, vec![SeccompRule::new(vec![is_family])?])].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(errno),
        TargetArch::try_from(std::env::consts::ARCH)?,
    )?;
    let program: BpfProgram = filter.try_into()?;
    seccompiler::apply_filter(&program)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("refuse-sockets: only Linux has seccomp");
    ExitCode::from(2)
}
