//! What the schema worker holds (F2 of the architect's review of #372): a
//! global allocator that counts the heap the worker holds and ends it, with
//! [`EXIT_MEMORY`], before it would hold more than its limit
//! ([`set_limit`]). It is the memory bound on every platform, with
//! `RLIMIT_AS` as a backstop above it (`worker::LIMITS`; on macOS from 15.4
//! in an arm64 build, #584). An allocation the system refuses, as the
//! address space does past its backstop, ends the worker with
//! [`EXIT_MEMORY`] too: it is the same limit, met before the count (#584,
//! 8131134508), and a null handed back would make Rust abort the worker,
//! which the host does not read as a limit. The host reads the exit
//! status, never the worker's words, to name the limit.
//!
//! Each allocation is charged what the system allocator is likely to use
//! for it ([`charge`]), not only the bytes asked for, so many small
//! allocations cannot hold several times the limit. The same count bounds
//! the compiled schemas a worker keeps (`Schemas`, point 14 of #347).
//!
//! Where [`Counted`] is not the global allocator, [`held`] stays 0 and
//! nothing is bounded: only the worker's binary, and this crate's unit
//! tests, install it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The exit status of a worker that would hold more than its limit.
pub const EXIT_MEMORY: u8 = callgate_proto::schema::SCHEMA_EXIT_MEMORY;

/// The bytes charged for what is allocated now.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// The most it may hold; none until [`set_limit`].
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// The counting allocator, over the system's.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counted;

/// From now on, an allocation that would take what is held past `bytes`
/// ends the process with [`EXIT_MEMORY`].
pub fn set_limit(bytes: usize) {
    LIMIT.store(bytes, Ordering::Relaxed);
}

/// The bytes charged for what is allocated now; 0 where [`Counted`] is not
/// the global allocator.
pub fn held() -> usize {
    HELD.load(Ordering::Relaxed)
}

/// What an allocation of `size` bytes is charged: with 16 bytes for the
/// allocator's own header, rounded up to 16, and never under 32, as glibc's
/// and macOS's allocators use at least that much for it.
pub const fn charge(size: usize) -> usize {
    let rounded = size.saturating_add(16).saturating_add(15) & !15;
    if rounded < 32 { 32 } else { rounded }
}

/// Charges `bytes` more, or ends the process if that would pass the limit.
fn take(bytes: usize) {
    let before = HELD.fetch_add(bytes, Ordering::Relaxed);
    if before.saturating_add(bytes) > LIMIT.load(Ordering::Relaxed) {
        over();
    }
}

/// Gives `bytes` back.
fn give(bytes: usize) {
    HELD.fetch_sub(bytes, Ordering::Relaxed);
}

/// Ends the process at once with [`EXIT_MEMORY`]: no unwinding, no exit
/// handlers and no allocation, from inside the allocator.
#[cfg(unix)]
#[allow(unsafe_code)]
fn over() -> ! {
    const SAID: &[u8] = b"callgate-schema-worker: it would hold more than its memory limit\n";
    // SAFETY: `write` reads `SAID.len()` bytes from a static slice, and
    // `_exit` ends the process without returning; neither allocates nor
    // touches Rust state. A failed write changes nothing.
    unsafe {
        libc::write(2, SAID.as_ptr().cast(), SAID.len());
        libc::_exit(i32::from(EXIT_MEMORY))
    }
}

#[cfg(not(unix))]
fn over() -> ! {
    std::process::abort()
}

/// Ends the process at once with [`EXIT_MEMORY`] for an allocation of
/// `size` bytes that the system refused while the count was under the
/// limit, after one line on stderr that says so and what was held: no
/// unwinding, no exit handlers and no allocation, from inside the
/// allocator.
#[cfg(unix)]
#[allow(unsafe_code)]
fn refused(size: usize) -> ! {
    let mut line = Line::new();
    line.push(b"callgate-schema-worker: the system refused an allocation of ");
    line.decimal(size);
    line.push(b" bytes, with ");
    line.decimal(held());
    line.push(b" bytes held\n");
    let said = line.bytes();
    // SAFETY: as in `over`: `write` reads `said.len()` bytes of a live
    // buffer on this stack, and `_exit` does not return.
    unsafe {
        libc::write(2, said.as_ptr().cast(), said.len());
        libc::_exit(i32::from(EXIT_MEMORY))
    }
}

#[cfg(not(unix))]
fn refused(_size: usize) -> ! {
    std::process::abort()
}

/// A line of at most 160 bytes on the stack, for [`refused`]: written to
/// with no allocation, and cut at its end.
struct Line {
    bytes: [u8; 160],
    len: usize,
}

impl Line {
    const fn new() -> Self {
        Self {
            bytes: [0; 160],
            len: 0,
        }
    }

    fn push(&mut self, more: &[u8]) {
        for &byte in more {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = byte;
                self.len += 1;
            }
        }
    }

    /// `n` in decimal.
    fn decimal(&mut self, mut n: usize) {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.push(&digits[at..]);
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

// SAFETY: every method passes its arguments to the system allocator
// unchanged and returns what it returned, so the `GlobalAlloc` contract is
// `System`'s; the count around each call only adds and subtracts.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        take(charge(layout.size()));
        // SAFETY: the caller's contract for `alloc`, passed on.
        let pointer = unsafe { System.alloc(layout) };
        if pointer.is_null() {
            give(charge(layout.size()));
            refused(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        take(charge(layout.size()));
        // SAFETY: the caller's contract for `alloc_zeroed`, passed on.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if pointer.is_null() {
            give(charge(layout.size()));
            refused(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(pointer, layout) };
        give(charge(layout.size()));
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let (old, new) = (charge(layout.size()), charge(new_size));
        if new > old {
            take(new - old);
        }
        // SAFETY: the caller's contract for `realloc`, passed on.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if moved.is_null() {
            // Refused: the old block stands, and so does its charge.
            if new > old {
                give(new - old);
            }
            refused(new_size);
        } else if new < old {
            give(old - new);
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gat_002_an_allocation_is_charged_what_the_allocator_uses_for_it() {
        assert_eq!(charge(0), 32);
        assert_eq!(charge(1), 32);
        assert_eq!(charge(16), 32);
        assert_eq!(charge(17), 48);
        assert_eq!(charge(1024), 1040);
        assert_eq!(charge(usize::MAX), usize::MAX & !15);
    }

    /// This crate's tests run with [`Counted`] as the global allocator
    /// (`lib.rs`): what is allocated is held until it is dropped.
    #[test]
    fn gat_002_what_is_allocated_is_held_until_it_is_dropped() {
        let before = held();
        let block = vec![1u8; 8 << 20];
        assert!(held() >= before + (8 << 20), "{} after {before}", held());
        drop(block);
        assert!(held() < before + (1 << 20), "{} after {before}", held());
    }

    /// Set for the child process of the test below.
    #[cfg(target_os = "linux")]
    const REFUSED_CHILD: &str = "CALLGATE_TEST_SCHEMA_REFUSED_CHILD";

    /// #584, the cause in 8131134508 and (a) of the ruling 8131229995: an
    /// allocation the system refuses while the count is under its limit
    /// ends the process with [`EXIT_MEMORY`], as one past the count does.
    /// On macOS the address space can refuse a block before the count
    /// reaches 512 MiB, and a null handed back made Rust abort the worker
    /// (SIGABRT), which the host does not read as the limit. The process
    /// says on stderr, in numbers only, the size refused and what it held,
    /// and Rust's own words for an abort never come. The child is this
    /// test binary, run again for the test after this one: it sets its own
    /// `RLIMIT_AS` to its size and 64 MiB more, then asks for 256 MiB with
    /// no count limit set, so only the address space refuses it. Linux
    /// only: no test on macOS sets an address-space limit (#601, rule 3);
    /// there the evidence is the hosted run of
    /// `gat_002_a_compile_that_passes_a_limit_is_tried_once_more_in_a_fresh_worker`.
    #[cfg(target_os = "linux")]
    #[test]
    fn gat_002_an_allocation_the_system_refuses_ends_the_process_as_its_memory_limit() {
        let ended = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "held::tests::gat_002_the_child_that_the_system_refuses_an_allocation",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(REFUSED_CHILD, "1")
            .output()
            .expect("the child runs");
        let stderr = String::from_utf8_lossy(&ended.stderr);
        assert_eq!(
            ended.status.code(),
            Some(i32::from(EXIT_MEMORY)),
            "{:?}\n{stderr}",
            ended.status
        );
        let said = "callgate-schema-worker: the system refused an allocation of 268435456 bytes, \
                    with ";
        let line = stderr
            .lines()
            .find(|line| line.starts_with(said))
            .unwrap_or_else(|| panic!("{stderr}"));
        let held = line
            .strip_prefix(said)
            .and_then(|rest| rest.strip_suffix(" bytes held"))
            .unwrap_or_else(|| panic!("{line}"));
        assert!(
            held.parse::<usize>().is_ok_and(|held| held < 64 << 20),
            "{line}"
        );
        assert!(!stderr.contains("memory allocation of"), "{stderr}");
    }

    /// The child of the test above; with no [`REFUSED_CHILD`] it does
    /// nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn gat_002_the_child_that_the_system_refuses_an_allocation() {
        use nix::sys::resource::{Resource, setrlimit};

        if std::env::var_os(REFUSED_CHILD).is_none() {
            return;
        }
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        let size_kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmSize:"))
            .and_then(|rest| rest.trim().strip_suffix("kB"))
            .and_then(|kib| kib.trim().parse().ok())
            .unwrap_or_else(|| panic!("no VmSize: {status}"));
        let limit = size_kib * 1024 + (64 << 20);
        setrlimit(Resource::RLIMIT_AS, limit, limit).expect("RLIMIT_AS");
        let mut block: Vec<u8> = Vec::new();
        let reserved = block.try_reserve_exact(256 << 20);
        panic!("256 MiB came back under a limit 64 MiB above its size: {reserved:?}");
    }

    /// Set, to `growth` or `zeroed`, for the child process of the two tests
    /// below.
    #[cfg(target_os = "linux")]
    const REFUSED_PATH_CHILD: &str = "CALLGATE_TEST_SCHEMA_REFUSED_PATH_CHILD";

    /// The tester's finding 1 on #584 (8137058800): (a) of 8131229995 holds
    /// on `realloc` too. A growing `Vec` or `String` reaches its large blocks
    /// through `realloc`, and macOS maps a large one beyond the count
    /// (8131134508, point 3). The child holds a block of 1 MiB under the
    /// same limit as the test above, its size and 64 MiB more, then grows it
    /// to 256 MiB: the system refuses the growth, and the process ends with
    /// [`EXIT_MEMORY`] and the line of numbers, as for a new block.
    #[cfg(target_os = "linux")]
    #[test]
    fn gat_002_a_growth_the_system_refuses_ends_the_process_as_its_memory_limit() {
        ends_as_the_limit("growth");
    }

    /// The same for `alloc_zeroed` (the tester's finding 1 on #584): the
    /// child asks for a zeroed block of 256 MiB (`vec![0u8; 256 << 20]`).
    #[cfg(target_os = "linux")]
    #[test]
    fn gat_002_a_zeroed_allocation_the_system_refuses_ends_the_process_as_its_memory_limit() {
        ends_as_the_limit("zeroed");
    }

    /// Runs this test binary again for the child below with `path`, and
    /// asserts that it ended with [`EXIT_MEMORY`] after the one line, in
    /// numbers only, for 256 MiB refused, and without Rust's words for an
    /// abort.
    #[cfg(target_os = "linux")]
    fn ends_as_the_limit(path: &str) {
        let ended = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "held::tests::gat_002_the_child_that_the_system_refuses_a_growth_or_a_zeroed_block",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(REFUSED_PATH_CHILD, path)
            .output()
            .expect("the child runs");
        let stderr = String::from_utf8_lossy(&ended.stderr);
        assert_eq!(
            ended.status.code(),
            Some(i32::from(EXIT_MEMORY)),
            "{path}: {:?}\n{stderr}",
            ended.status
        );
        let said = "callgate-schema-worker: the system refused an allocation of 268435456 bytes, \
                    with ";
        let line = stderr
            .lines()
            .find(|line| line.starts_with(said))
            .unwrap_or_else(|| panic!("{path}: {stderr}"));
        let held = line
            .strip_prefix(said)
            .and_then(|rest| rest.strip_suffix(" bytes held"))
            .unwrap_or_else(|| panic!("{path}: {line}"));
        assert!(
            held.parse::<usize>().is_ok_and(|held| held < 64 << 20),
            "{path}: {line}"
        );
        assert!(!stderr.contains("memory allocation of"), "{path}: {stderr}");
    }

    /// The child of the two tests above; with no [`REFUSED_PATH_CHILD`] it
    /// does nothing. Its limit is the one of
    /// [`gat_002_the_child_that_the_system_refuses_an_allocation`].
    #[cfg(target_os = "linux")]
    #[test]
    fn gat_002_the_child_that_the_system_refuses_a_growth_or_a_zeroed_block() {
        use nix::sys::resource::{Resource, setrlimit};

        let Some(path) = std::env::var_os(REFUSED_PATH_CHILD) else {
            return;
        };
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        let size_kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmSize:"))
            .and_then(|rest| rest.trim().strip_suffix("kB"))
            .and_then(|kib| kib.trim().parse().ok())
            .unwrap_or_else(|| panic!("no VmSize: {status}"));
        let limit = size_kib * 1024 + (64 << 20);
        setrlimit(Resource::RLIMIT_AS, limit, limit).expect("RLIMIT_AS");
        if path == "growth" {
            // A block of 1 MiB with one byte in it, grown to 256 MiB in
            // all: `realloc` from 1 MiB to 256 MiB.
            let mut block: Vec<u8> = Vec::with_capacity(1 << 20);
            block.push(1);
            let reserved = block.try_reserve_exact((256 << 20) - block.len());
            panic!("the growth to 256 MiB came back under the limit: {reserved:?}");
        }
        assert_eq!(path, "zeroed", "no such path");
        let block = std::hint::black_box(vec![0u8; 256 << 20]);
        panic!(
            "a zeroed 256 MiB came back under the limit: {} bytes",
            block.len()
        );
    }
}
