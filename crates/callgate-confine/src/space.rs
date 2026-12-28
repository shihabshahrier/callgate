//! The address space (#584): whether a mapping of a size fits, found by
//! making it, and an exit that skips everything.
//!
//! Both are for moments when little else may run: the self-check right
//! after the address-space limit is set, and the script worker's panic
//! hook, which asks whether the address space is what refused a stack
//! segment. So neither allocates nor formats. The allocator cannot answer
//! the question instead: it would serve a small request from memory it
//! already holds, and the stack segments are not its own. nix offers
//! `mmap` and `munmap` only as `unsafe` functions and has no `_exit`, so
//! these are `callgate-confine`'s other `unsafe` calls, beside the probe's
//! `procargs`, each with what it relies on.

use std::num::NonZeroUsize;

/// What a mapping of a size got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    /// It was mapped, then unmapped at once.
    Fits,
    /// The address space refused it (`ENOMEM`).
    Refused,
    /// It failed otherwise, with this errno: the `mmap`, or the `munmap`
    /// right after it. A mapping that stayed would take the room a later
    /// question asks about, and make that answer wrong, so a failed unmap
    /// is no answer at all (the architect's read of #584).
    Failed(i32),
}

/// Maps `bytes` of address space that can be neither read nor written
/// (`PROT_NONE`), and unmaps it at once. Such a mapping counts against
/// `RLIMIT_AS` as any mapping does, and is never backed by memory (Linux
/// does not charge a mapping that cannot be written to its overcommit
/// account).
#[allow(unsafe_code)]
pub fn try_map(bytes: NonZeroUsize) -> Mapping {
    use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous, munmap};

    // SAFETY: a new anonymous mapping at an address the kernel chooses
    // (`None`) cannot overlap memory this process uses, and nothing reads
    // or writes it.
    let mapped =
        unsafe { mmap_anonymous(None, bytes, ProtFlags::PROT_NONE, MapFlags::MAP_PRIVATE) };
    match mapped {
        Ok(address) => {
            // SAFETY: exactly the mapping made above, by its address and
            // length, and nothing holds a reference into it.
            match unsafe { munmap(address, bytes.get()) } {
                Ok(()) => Mapping::Fits,
                Err(errno) => Mapping::Failed(errno as i32),
            }
        }
        Err(nix::errno::Errno::ENOMEM) => Mapping::Refused,
        Err(errno) => Mapping::Failed(errno as i32),
    }
}

/// Ends the process now with `code` (`_exit`): no destructor, no flush of
/// a buffer, no exit handler. A frame half written to stdout stays half
/// written, which the host reads as a worker that died.
#[allow(unsafe_code)]
pub fn exit_now(code: i32) -> ! {
    // SAFETY: `_exit` has no precondition and does not return.
    unsafe { libc::_exit(code) }
}
