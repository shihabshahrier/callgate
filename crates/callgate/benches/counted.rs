//! Counted work per call of `gate_overhead`'s `calls_call` (#12, #373;
//! testing.md, "Counted work"). The box is shared, so time per call moves
//! with load; the system calls a call makes, as `strace -f -c` counts them,
//! do not, and are what a change to the call path is judged by.
//!
//! The fixture is `gate_overhead`'s: `svc` on loopback, callgate in front of
//! it, `durability = "process"`. `COUNTED_MODE=call` (the default) makes
//! `COUNTED_N` calls (default 4,000) through `Bench::call`, the path
//! `calls_call` times; `COUNTED_MODE=mock` makes them straight to `svc`, as
//! `mock_alone` does. Two modes show whether one process's store writes
//! wait on each other (criterion 7 of #373): `pair` makes the same calls
//! two at a time, in the bench's one conversation, and `script` makes them
//! one at a time while another task runs a five-call script through
//! `execute_code` over and over, so its journal writes meet theirs. In
//! those modes a call in a conversation active within the touch margin
//! writes nothing to it, so `new` and `new_pair` make every call write:
//! `svc.ping` is labelled `untrusted`, and each call is in a conversation of
//! its own, whose row its answer adds, one at a time or two at once. The
//! numbers are per direct call. `COUNTED_WARM` calls (default 200) come
//! first. The
//! process's user and system CPU time, context switches and minor faults
//! (`getrusage(RUSAGE_SELF)`, every thread) are read around the loop and
//! printed per call as one JSON line.
//!
//! `COUNTED_DURABILITY` is the journal's `durability`, `process` (the
//! default) or `fsync`. With `COUNTED_TIMES=<file>`, each call of the loop
//! is timed and written to `<file>` when the loop ends: a first line
//! `# pid <pid> mode <mode> durability <durability> n <n>`, then one line
//! per call, `<start> <end>`, in microseconds since 1970 on the system's
//! wall clock, so they line up with `strace -ttt` (#378). With
//! `COUNTED_LOG=<filter>` (a `tracing` filter such as
//! `callgate_journal=debug`), callgate's log goes to stderr, so the
//! checkpoint task's closes and how long each held the write turn can be
//! read.
//!
//! With `COUNTED_GATE` set, the process prints `ready <pid>` after the
//! warm-up, lets any process of the user trace it (Yama's
//! `PR_SET_PTRACER`), and waits for a line on stdin; after the loop it
//! prints `done` and waits again, so a `strace -f -c -p <pid>` started at
//! `ready` and stopped at `done` sees the loop and nothing else.
//!
//! Linux only. Not a criterion bench, and not run by `bench-check`:
//!
//! ```sh
//! cargo build --release --locked -p callgate-cli --bin callgate-worker
//! cargo bench --locked -p callgate --bench counted
//! ```

#[cfg(target_os = "linux")]
mod support;

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("counted runs on Linux only");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Instant, UNIX_EPOCH};

    use callgate_testkit::{Revision, connect_http};
    use nix::sys::resource::{UsageWho, getrusage};
    use rmcp::model::CallToolRequestParams;
    use serde_json::json;

    use super::support;

    /// `svc.ping`'s label in the `new` modes: a source, so a call's answer
    /// adds it to the call's conversation.
    const UNTRUSTED: &str = "\n[[label]]\ntools = [\"svc.ping\"]\nadd   = [\"untrusted\"]\n";

    /// The script `COUNTED_MODE=script` runs beside the direct calls.
    const SCRIPT: &str = "for _ in range(5):\n    svc.ping()\n";

    /// What `getrusage` gives for the process, in the units printed.
    #[derive(Clone, Copy)]
    struct Usage {
        user_us: i64,
        sys_us: i64,
        minflt: i64,
        vcsw: i64,
        ivcsw: i64,
    }

    fn usage() -> Usage {
        let usage = getrusage(UsageWho::RUSAGE_SELF).expect("getrusage");
        let micros = |time: nix::sys::time::TimeVal| time.tv_sec() * 1_000_000 + time.tv_usec();
        Usage {
            user_us: micros(usage.user_time()),
            sys_us: micros(usage.system_time()),
            minflt: usage.minor_page_faults(),
            vcsw: usage.voluntary_context_switches(),
            ivcsw: usage.involuntary_context_switches(),
        }
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name).map_or(default, |value| value.parse().expect(name))
    }

    fn wait_for_line(stdin: &mut impl BufRead) {
        let mut line = String::new();
        stdin.read_line(&mut line).expect("a line on stdin");
    }

    pub(super) fn main() {
        let mode = std::env::var("COUNTED_MODE").unwrap_or_else(|_| "call".to_owned());
        let gated = std::env::var_os("COUNTED_GATE").is_some();
        let n = env_usize("COUNTED_N", 4000);
        let warm = env_usize("COUNTED_WARM", 200);
        let through_callgate = match mode.as_str() {
            "call" | "pair" | "script" | "new" | "new_pair" => true,
            "mock" => false,
            other => {
                panic!("COUNTED_MODE is call, mock, pair, script, new or new_pair, not {other}")
            }
        };
        let fresh = mode.starts_with("new");
        let durability =
            std::env::var("COUNTED_DURABILITY").unwrap_or_else(|_| "process".to_owned());
        assert!(
            matches!(durability.as_str(), "process" | "fsync"),
            "COUNTED_DURABILITY is process or fsync, not {durability}"
        );
        let times_to = std::env::var_os("COUNTED_TIMES").map(std::path::PathBuf::from);
        if let Ok(filter) = std::env::var("COUNTED_LOG") {
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .init();
        }

        let runtime = support::runtime();
        let fixture = if fresh {
            support::fixture_with(&runtime, &durability, UNTRUSTED, false)
        } else {
            support::fixture(&runtime, &durability)
        };
        let bench = &fixture.bench;
        let tool = runtime
            .block_on(bench.tool("svc", "ping"))
            .expect("svc.ping");
        let client = runtime
            .block_on(connect_http(&fixture.url, Revision::V2026_07_28))
            .expect("a client of svc");
        let ping = || CallToolRequestParams::new("ping").with_arguments(serde_json::Map::new());
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let one = || async {
            if fresh {
                let conversation = format!("counted-{}", calls.fetch_add(1, Ordering::Relaxed));
                bench
                    .call_in(&conversation, "svc", &tool, json!({}))
                    .await
                    .expect("an allowed call");
            } else if through_callgate {
                bench
                    .call("svc", &tool, json!({}))
                    .await
                    .expect("an allowed call");
            } else {
                client.call_tool(ping()).await.expect("svc answers");
            }
        };

        runtime.block_on(async {
            for _ in 0..warm {
                one().await;
            }
            if mode == "script" {
                // A warm pool.
                bench.execute_code(SCRIPT).await.expect("the script runs");
            }
        });

        let stdin = std::io::stdin();
        let mut stdin = stdin.lock();
        if gated {
            rustix::process::set_ptracer(rustix::process::PTracer::Any)
                .expect("prctl(PR_SET_PTRACER)");
            println!("ready {}", std::process::id());
            std::io::stdout().flush().expect("stdout");
            wait_for_line(&mut stdin);
        }

        // `COUNTED_TIMES`: each call's start and end on the wall clock.
        let times = std::sync::Mutex::new(Vec::<(u128, u128)>::new());
        let wall_us = || {
            // The system's clock, read as callgate reads it (#266).
            callgate::clock::Clock::now(&callgate::clock::SystemClock)
                .expect("the system's clock")
                .duration_since(UNIX_EPOCH)
                .expect("after 1970")
                .as_micros()
        };
        let call = || async {
            if times_to.is_none() {
                return one().await;
            }
            let start = wall_us();
            one().await;
            let end = wall_us();
            times.lock().expect("the times").push((start, end));
        };
        let before = usage();
        let begun = Instant::now();
        let scripts = std::sync::atomic::AtomicUsize::new(0);
        runtime.block_on(async {
            match mode.as_str() {
                "pair" | "new_pair" => {
                    for _ in 0..n / 2 {
                        tokio::join!(call(), call());
                    }
                }
                "script" => {
                    let stop = AtomicBool::new(false);
                    let scripted = async {
                        while !stop.load(Ordering::Relaxed) {
                            bench.execute_code(SCRIPT).await.expect("the script runs");
                            scripts.fetch_add(1, Ordering::Relaxed);
                        }
                    };
                    let direct = async {
                        for _ in 0..n {
                            call().await;
                        }
                        stop.store(true, Ordering::Relaxed);
                    };
                    tokio::join!(scripted, direct);
                }
                _ => {
                    for _ in 0..n {
                        call().await;
                    }
                }
            }
        });
        let wall = begun.elapsed();
        let after = usage();
        if let Some(path) = &times_to {
            use std::fmt::Write as _;
            let mut text = format!(
                "# pid {} mode {mode} durability {durability} n {n}\n",
                std::process::id()
            );
            for (start, end) in times.lock().expect("the times").iter() {
                writeln!(text, "{start} {end}").expect("a string");
            }
            std::fs::write(path, text).expect("write COUNTED_TIMES");
        }

        if gated {
            println!("done");
            std::io::stdout().flush().expect("stdout");
            wait_for_line(&mut stdin);
        }

        #[allow(clippy::cast_precision_loss)]
        let per = |value: i64| value as f64 / n as f64;
        let user = per(after.user_us - before.user_us);
        let sys = per(after.sys_us - before.sys_us);
        println!(
            "{}",
            json!({
                "mode": mode,
                "n": n,
                "user_us": user,
                "sys_us": sys,
                "cpu_us": user + sys,
                "wall_us": wall.as_secs_f64() * 1e6 / n as f64,
                "vcsw": per(after.vcsw - before.vcsw),
                "ivcsw": per(after.ivcsw - before.ivcsw),
                "minflt": per(after.minflt - before.minflt),
                "scripts": scripts.load(Ordering::Relaxed),
            })
        );
        std::io::stdout().flush().expect("stdout");

        drop(client);
        runtime
            .block_on(fixture.bench.close())
            .expect("the journal stored every record");
    }
}
