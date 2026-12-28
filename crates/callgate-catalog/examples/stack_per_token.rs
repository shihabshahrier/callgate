//! #567: the most stack one token can cost the parser, parse and the drops
//! inside it, measured on a thread far larger than any need, so the parser
//! never leaves it (`stacker` grows only within 100 KiB of the end).
//!
//! The peak is the resident size of the thread's stack mapping after the
//! parse (/proc/self/smaps): a fresh mapping of a size glibc does not
//! cache, so every resident page is one the run touched.
//!
//! `cargo run -p callgate-catalog --example stack_per_token [--release] -- <shape> <n> [MiB]`
//! prints one line: shape, n, tokens, bytes, peak KiB, bytes a token, depth.
//! `list` prints the shapes; the third argument sets the thread's stack.
//! Linux only (it reads `/proc`).
//!
//! `callgate_proto::STACK_A_TOKEN` is the worst figure of these shapes at
//! 98,000 tokens in each profile, and its doc says where the table is.

use std::fs;

const THREAD: usize = 3 << 30;

fn shapes(n: usize) -> Vec<(&'static str, String)> {
    let h = n / 2;
    vec![
        ("yield list", format!("x = {}1\n", "yield 1, ".repeat(n))),
        (
            "yield list, f( with a target",
            format!(
                "x = {}f({}yield 1 = 1)\n",
                "yield 1, ".repeat(h),
                "yield 1, ".repeat(h)
            ),
        ),
        (
            "yield list, f( inner only",
            format!("x = f({}yield 1 = 1)\n", "yield 1, ".repeat(n)),
        ),
        ("lambda chain", format!("x = {}1\n", "lambda: ".repeat(n))),
        (
            "lambda chain, f( with a target",
            format!(
                "x = {}f({}1 = 1)\n",
                "lambda: ".repeat(h),
                "lambda: ".repeat(h)
            ),
        ),
        (
            "lambda defaults",
            format!("x = {}1{}\n", "lambda a=".repeat(n), ": a".repeat(n)),
        ),
        ("unary -", format!("x = {}1\n", "-".repeat(n))),
        ("not", format!("x = {}1\n", "not ".repeat(n))),
        ("await", format!("x = {}1\n", "await ".repeat(n))),
        ("power", format!("x = {}1\n", "2**".repeat(n))),
        (
            "conditional",
            format!("x = {}a\n", "a if a else ".repeat(n)),
        ),
        ("star yield", format!("x = {}1\n", "yield *".repeat(n))),
        (".b chain", format!("x = a{}\n", ".b".repeat(n))),
        ("[0] chain", format!("x = a{}\n", "[0]".repeat(n))),
        ("() chain", format!("x = f{}\n", "()".repeat(n))),
        (
            "brackets (",
            format!("x = {}1{}\n", "(".repeat(n), ")".repeat(n)),
        ),
        (
            "brackets [",
            format!("x = {}1{}\n", "[".repeat(n), "]".repeat(n)),
        ),
        (
            "brackets {",
            format!("x = {}1{}\n", "{".repeat(n), "}".repeat(n)),
        ),
        (
            "calls f(",
            format!("x = {}1{}\n", "f(".repeat(n), ")".repeat(n)),
        ),
        ("bare (", "(".repeat(n)),
        ("bare [", "[".repeat(n)),
        ("bare -", "-".repeat(n)),
        (
            "f-strings",
            format!("x = {}1{}\n", "f\"{".repeat(n), "}\"".repeat(n)),
        ),
        (
            "comprehensions",
            format!("x = {}b{}\n", "[a for a in ".repeat(n), "]".repeat(n)),
        ),
        (
            "patterns",
            format!(
                "match x:\n    case {}_{}:\n        pass\n",
                "[".repeat(n),
                "]".repeat(n)
            ),
        ),
        (
            "match subject, yield list",
            format!(
                "match {}1:\n    case _:\n        pass\n",
                "yield 1, ".repeat(n)
            ),
        ),
        (
            "match subject, unary",
            format!("match {}1:\n    case _:\n        pass\n", "-".repeat(n)),
        ),
        (
            "match rewind, after a yield list",
            format!("x = {}1\nmatch {}1\n", "yield 1, ".repeat(h), "-".repeat(h)),
        ),
        (
            "with rewind, yield list",
            format!("with ({}1):\n    pass\n", "yield 1, ".repeat(n)),
        ),
        (
            "with rewind, unary",
            format!("with ({}1):\n    pass\n", "-".repeat(n)),
        ),
        (
            "with rewind, brackets",
            format!("with ({}1{}):\n    pass\n", "(".repeat(n), ")".repeat(n)),
        ),
        (
            "with items, yield list",
            format!("with ({}1 as a, b):\n    pass\n", "yield 1, ".repeat(n)),
        ),
        (
            "target tuple",
            format!("{}a{} = 1\n", "(a, ".repeat(n), ")".repeat(n)),
        ),
        (
            "target list",
            format!("{}a{} = 1\n", "[a, ".repeat(n), "]".repeat(n)),
        ),
        ("target star", format!("{}a = 1\n", "*".repeat(n))),
        (
            "del tuple",
            format!("del {}a{}\n", "(a, ".repeat(n), ")".repeat(n)),
        ),
        (
            "for target",
            format!(
                "for {}a{} in b:\n    pass\n",
                "(a, ".repeat(n),
                ")".repeat(n)
            ),
        ),
        ("augmented target", format!("{}a += 1\n", "-".repeat(n))),
        (
            "yield list target",
            format!("{}1 = 1\n", "yield 1, ".repeat(n)),
        ),
        ("lambda target", format!("{}1 = 1\n", "lambda: ".repeat(n))),
        (
            "walrus",
            format!("x = {}1{}\n", "(a := ".repeat(n), ")".repeat(n)),
        ),
        (
            "dict values",
            format!("x = {}1{}\n", "{a: ".repeat(n), "}".repeat(n)),
        ),
        (
            "slices",
            format!("x = a{}1{}\n", "[1:".repeat(n), "]".repeat(n)),
        ),
        (
            "keyword args",
            format!("x = {}1{}\n", "f(a=".repeat(n), ")".repeat(n)),
        ),
        ("decorators", format!("{}def f(): pass\n", "@a\n".repeat(n))),
        (
            "blocks",
            (0..n.min(400))
                .map(|level| format!("{}if 1:\n", " ".repeat(level)))
                .collect::<String>()
                + &" ".repeat(n.min(400))
                + "pass\n",
        ),
        (
            "error recovery a.. ..",
            format!("x = a{}\n", ".. ".repeat(n)),
        ),
        ("string concat", format!("x = {}\n", "'a' ".repeat(n))),
        ("yield from", format!("x = {}1\n", "yield from ".repeat(n))),
        (
            "starred in yield",
            format!("x = {}1\n", "yield *a, ".repeat(n)),
        ),
        (
            "print args yield",
            format!("print({}1)\n", "(yield 1), ".repeat(n)),
        ),
        (
            "type params",
            format!("def f[{}T](): pass\n", "T: (".repeat(n)),
        ),
        ("global stmts", "a;".repeat(n)),
        (
            "lambda outer, yield f( inner",
            format!(
                "x = {}f({}yield 1 = 1)\n",
                "lambda: ".repeat(h),
                "yield 1, ".repeat(h)
            ),
        ),
        (
            "with rewind, yield f(",
            format!(
                "with ({}f({}yield 1 = 1)):\n    pass\n",
                "yield 1, ".repeat(h),
                "yield 1, ".repeat(h)
            ),
        ),
        (
            "match rewind, yield f(",
            format!(
                "match {}f({}yield 1 = 1):\n    case _:\n        pass\n",
                "yield 1, ".repeat(h),
                "yield 1, ".repeat(h)
            ),
        ),
        (
            "with rewind, after a yield list",
            format!(
                "with ({}(yield 1, {}1) as a):\n    pass\n",
                "yield 1, ".repeat(h),
                "yield 1, ".repeat(h)
            ),
        ),
        (
            "match, yield list subject then rewind",
            format!("match {}1, = 1\n", "yield 1, ".repeat(n)),
        ),
    ]
}

/// Tokens as `callgate_proto::prescan` counts them: all but a comment, a
/// line break inside brackets or on a blank line, and the end.
fn tokens(source: &str) -> usize {
    use ruff_python_ast::token::TokenKind;
    use ruff_python_parser::{Mode, lexer};
    let mut lexer = lexer::lex(source, Mode::Module);
    let mut n = 0;
    loop {
        match lexer.next_token() {
            TokenKind::EndOfFile => return n,
            TokenKind::Comment | TokenKind::NonLogicalNewline => {}
            _ => n += 1,
        }
    }
}

/// The resident KiB of the stack mapping that holds `here`.
fn resident_kib(here: usize) -> u64 {
    let smaps = fs::read_to_string("/proc/self/smaps").expect("smaps");
    let mut inside = false;
    for line in smaps.lines() {
        if let Some((range, _)) = line.split_once(' ')
            && let Some((start, end)) = range.split_once('-')
            && let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            )
        {
            inside = start <= here && here < end;
            continue;
        }
        if inside && let Some(rest) = line.strip_prefix("Rss:") {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse()
                .expect("kB");
        }
    }
    panic!("no mapping holds {here:#x}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("list") {
        for (name, _) in shapes(1) {
            println!("{name}");
        }
        return;
    }
    let name = args[1].clone();
    let n: usize = args[2].parse().expect("n");
    // The thread's stack, in MiB: by default far past any need.
    let thread = args
        .get(3)
        .map(|mib| mib.parse::<usize>().expect("MiB") << 20)
        .unwrap_or(THREAD);
    let (_, source) = shapes(n)
        .into_iter()
        .find(|(shape, _)| *shape == name)
        .unwrap_or_else(|| panic!("no shape {name}"));
    let count = tokens(&source);
    let bytes = source.len();
    let line = std::thread::Builder::new()
        .stack_size(thread)
        .spawn(move || {
            let marker = 0u8;
            let here = std::ptr::addr_of!(marker) as usize;
            let before = resident_kib(here);
            let parsed = ruff_python_parser::parse_unchecked_source(
                &source,
                ruff_python_ast::PySourceType::Python,
            );
            let parse = resident_kib(here);
            let depth = callgate_proto::tree::measure(parsed.syntax()).depth;
            callgate_proto::tree::teardown(parsed.into_syntax());
            let peak = parse.saturating_sub(before);
            format!(
                "{name}\t{n}\t{count}\t{bytes}\t{peak}\t{:.1}\t{depth}",
                (peak * 1024) as f64 / count.max(1) as f64
            )
        })
        .expect("thread")
        .join()
        .expect("no panic");
    println!("{line}");
}
