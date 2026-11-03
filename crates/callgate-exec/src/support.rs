//! What this host offers the Tier 0 sandbox (DX-005: `callgate doctor`),
//! read from the kernel without confining anything: Landlock's ABI,
//! seccomp, user namespaces and cgroup v2's controllers. The worker needs
//! Landlock and seccomp; the rest is reported for the operator.

/// The newest Landlock ABI the worker asks for (`confine.rs`): an older one
/// confines the worker partly (best effort).
pub const LANDLOCK_ABI: u8 = 6;

/// What the host offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Support {
    /// Landlock's ABI version; `None` when the kernel has no Landlock, or
    /// it is off.
    pub landlock_abi: Option<u8>,
    /// Whether the kernel filters system calls (seccomp).
    pub seccomp: bool,
    /// Whether unprivileged user namespaces can be created; `None` when it
    /// cannot be told.
    pub user_namespaces: Option<bool>,
    /// cgroup v2's controllers at the root; `None` without cgroup v2.
    pub cgroup_v2_controllers: Option<Vec<String>>,
}

/// What this host offers. Off Linux, all of it is absent: the worker
/// confines itself with Seatbelt on macOS, and nothing elsewhere.
pub fn support() -> Support {
    #[cfg(target_os = "linux")]
    {
        linux::support()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Support::default()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, Scope,
    };

    use super::Support;

    pub(super) fn support() -> Support {
        Support {
            landlock_abi: landlock_abi(),
            seccomp: seccomp(),
            user_namespaces: user_namespaces(),
            cgroup_v2_controllers: std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")
                .ok()
                .map(|text| text.split_whitespace().map(str::to_owned).collect()),
        }
    }

    /// The newest ABI whose every right the kernel handles: a ruleset that
    /// requires them is created, then dropped, never applied.
    fn landlock_abi() -> Option<u8> {
        let abis = [
            (ABI::V6, 6),
            (ABI::V5, 5),
            (ABI::V4, 4),
            (ABI::V3, 3),
            (ABI::V2, 2),
            (ABI::V1, 1),
        ];
        abis.into_iter()
            .find(|(abi, _)| {
                let mut ruleset = Ruleset::default()
                    .set_compatibility(CompatLevel::HardRequirement)
                    .handle_access(AccessFs::from_all(*abi));
                if !AccessNet::from_all(*abi).is_empty() {
                    ruleset = ruleset.and_then(|r| r.handle_access(AccessNet::from_all(*abi)));
                }
                if !Scope::from_all(*abi).is_empty() {
                    ruleset = ruleset.and_then(|r| r.scope(Scope::from_all(*abi)));
                }
                ruleset.and_then(Ruleset::create).is_ok()
            })
            .map(|(_, version)| version)
    }

    /// Whether `/proc/self/status` has a `Seccomp` line: the kernel was
    /// built with seccomp.
    fn seccomp() -> bool {
        std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|status| status.lines().any(|line| line.starts_with("Seccomp:")))
    }

    /// `user.max_user_namespaces` above 0, and, where the kernel has it,
    /// `kernel.unprivileged_userns_clone` on.
    fn user_namespaces() -> Option<bool> {
        let number =
            |path: &str| -> Option<u64> { std::fs::read_to_string(path).ok()?.trim().parse().ok() };
        let max = number("/proc/sys/user/max_user_namespaces")?;
        let clone = number("/proc/sys/kernel/unprivileged_userns_clone").unwrap_or(1);
        Some(max > 0 && clone == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn dx_005_linux_support_is_read_without_confining_this_process() {
        let found = support();
        // The worker confines itself with Landlock and seccomp, so a host
        // that runs the tests has both.
        assert!(
            found
                .landlock_abi
                .is_some_and(|abi| (1..=LANDLOCK_ABI).contains(&abi))
        );
        assert!(found.seccomp);
        // Nothing was applied: this process can still open any file.
        std::fs::read_to_string("/proc/self/status").expect("still readable");
        assert!(std::fs::File::open("/").is_ok());
    }
}
